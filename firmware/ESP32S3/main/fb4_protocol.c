#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "lwip/sockets.h"
#include "lwip/inet.h"

#include "esp_log.h"
#include "esp_err.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_mac.h"

#include "app_config.h"
#include "fb4_core.h"
#include "fb4_protocol.h"
#include "rp_manager.h"
#include "protocol_stream_stats.h"

/*
   FB4 receiver emulation. The wire behaviour follows the proj-beyond-fb
   Python receiver (beyond58/fb4_mock) that live BEYOND 5.8.0.2193 streamed
   to. Host tests for the portable core are in test/fb4/.
*/

#define FB4_MAX_POINTS 8192u
#define FB4_SLOTS 4
#define FB4_MAX_MESSAGE (FB4_HEADER_BYTES + 160u * 1024u)
#define FB4_MAX_DECLARED (1u << 20)   /* larger totals are a framing error */
#define FB4_REPLY_BYTES 640u

#define FB4_IDLE_TIMEOUT_US 5000000LL      /* BEYOND sends something at least every second */
#define FB4_FRAME_TIMEOUT_US 1000000LL     /* no E02 while enabled: blank */
#define FB4_BEACON_INTERVAL_US 1000000LL
#define FB4_PROBE_REPLY_GAP_US 250000LL
#define FB4_KEY_RETRY_US 5000000LL

#define FB4_PREFILL_PACKETS 4u
#define FB4_RP_BUFFER_SIZE_SAMPLES 4096u
#define FB4_RP_BUFFER_HIGH_WATER_SAMPLES 3072u
#define FB4_RP_BUFFER_LOW_WATER_SAMPLES 2560u

#define FB4_STACK_TCP 8192u
#define FB4_STACK_UDP 4096u
#define FB4_STACK_FEED 6144u

#if BOARD_VERSION == 1
#define FB4_FEED_TASK_CORE 0
#define FB4_FEED_TASK_PRIORITY 5
#else
#define FB4_FEED_TASK_CORE 1
#define FB4_FEED_TASK_PRIORITY 7
#endif

static const char *TAG = "fb4";

typedef struct {
    int16_t (*samples)[RP_SAMPLE_CHANNELS];
    uint32_t count;
    uint32_t pps;
    bool repeat;
} fb4_slot_t;

/* ---- Shared state ------------------------------------------------------ */

static fb4_identity_t s_identity;
static uint8_t *s_table;               /* first 16 KiB of FB4KEY.BIN */
static int64_t s_table_retry_us;

static fb4_slot_t s_slots[FB4_SLOTS];
static portMUX_TYPE s_queue_mux = portMUX_INITIALIZER_UNLOCKED;
static int s_free[FB4_SLOTS];
static int s_free_n;
static int s_pending[2];
static int s_pending_n;
static int s_playing = -1;             /* feed task only, under the mux */
static int s_writing = -1;             /* network task's decode slot, under the mux */
static volatile bool s_clear_request;

static volatile bool s_streaming;      /* enabled by BEYOND and fed recently */
static volatile bool s_output_started;
static uint32_t s_prefill_packets;
static uint32_t s_rate;

static TaskHandle_t s_feed_task;
static int16_t s_feed_packet[RP_STREAM_SAMPLES_PER_PACKET][RP_SAMPLE_CHANNELS];

static portMUX_TYPE s_status_mux = portMUX_INITIALIZER_UNLOCKED;
static fb4_status_t s_status;
static volatile uint32_t s_host_ip;    /* network order; 0 = unknown */

/* ---- Frame queue ------------------------------------------------------- */

static void queue_reset_locked(void)
{
    s_free_n = 0;
    for (int i = 0; i < FB4_SLOTS; i++) {
        if (i != s_playing && i != s_writing) {
            s_free[s_free_n++] = i;
        }
    }
    s_pending_n = 0;
}

/* Network task: a slot to decode into. Steals the oldest pending frame when needed. */
static int queue_acquire(void)
{
    int idx = -1;
    bool dropped = false;
    portENTER_CRITICAL(&s_queue_mux);
    if (s_free_n > 0) {
        idx = s_free[--s_free_n];
    } else if (s_pending_n > 0) {
        idx = s_pending[0];
        s_pending[0] = s_pending[1];
        s_pending_n--;
        dropped = true;
    }
    s_writing = idx;
    portEXIT_CRITICAL(&s_queue_mux);
    if (dropped) {
        portENTER_CRITICAL(&s_status_mux);
        s_status.frames_dropped++;
        portEXIT_CRITICAL(&s_status_mux);
    }
    return idx;
}

static void queue_release(int idx)
{
    portENTER_CRITICAL(&s_queue_mux);
    s_writing = -1;
    s_free[s_free_n++] = idx;
    portEXIT_CRITICAL(&s_queue_mux);
}

static void queue_publish(int idx)
{
    bool dropped = false;
    portENTER_CRITICAL(&s_queue_mux);
    if (s_pending_n == 2) {
        s_free[s_free_n++] = s_pending[0];
        s_pending[0] = s_pending[1];
        s_pending_n = 1;
        dropped = true;
    }
    s_writing = -1;
    s_pending[s_pending_n++] = idx;
    portEXIT_CRITICAL(&s_queue_mux);
    if (dropped) {
        portENTER_CRITICAL(&s_status_mux);
        s_status.frames_dropped++;
        portEXIT_CRITICAL(&s_status_mux);
    }
}

/* Feed task: move to the next pending frame, if any. */
static bool queue_next(void)
{
    bool moved = false;
    portENTER_CRITICAL(&s_queue_mux);
    if (s_pending_n > 0) {
        if (s_playing >= 0) {
            s_free[s_free_n++] = s_playing;
        }
        s_playing = s_pending[0];
        s_pending[0] = s_pending[1];
        s_pending_n--;
        moved = true;
    }
    portEXIT_CRITICAL(&s_queue_mux);
    return moved;
}

static void queue_clear(void)
{
    portENTER_CRITICAL(&s_queue_mux);
    s_playing = -1;
    queue_reset_locked();
    portEXIT_CRITICAL(&s_queue_mux);
}

/* ---- Point conversion -------------------------------------------------- */

static inline int16_t c8(uint8_t v)
{
    return (int16_t)((int32_t)(((uint16_t)v << 8) | v) - 32768);
}

typedef struct {
    fb4_slot_t *slot;
    bool shutter_open;
} decode_ctx_t;

static bool sink_section(void *ctx, uint32_t pps, uint8_t color_shift)
{
    (void)ctx;
    (void)pps;
    (void)color_shift;  /* colour delay is the RP's colour-shift setting */
    return true;
}

static bool sink_point(void *ctx, const fb4_point_t *p)
{
    decode_ctx_t *d = ctx;
    fb4_slot_t *slot = d->slot;
    if (slot->count >= FB4_MAX_POINTS) {
        return false;
    }
    int16_t *out = slot->samples[slot->count++];
    /* Offset-binary X; Y grows downward on the wire, upward at the scanner. */
    out[0] = (int16_t)(p->x ^ 0x8000u);
    int32_t y = 32768 - (int32_t)p->y;
    out[1] = (int16_t)(y > 32767 ? 32767 : y);
    if (d->shutter_open) {
        uint8_t i = p->r > p->g ? p->r : p->g;
        i = i > p->b ? i : p->b;
        out[2] = c8(p->r);
        out[3] = c8(p->g);
        out[4] = c8(p->b);
        out[5] = c8(i);
        out[6] = c8(p->c4);
        out[7] = c8(p->c5);
    } else {
        for (int c = 2; c < RP_SAMPLE_CHANNELS; c++) {
            out[c] = INT16_MIN;
        }
    }
    return true;
}

/* ---- RP output --------------------------------------------------------- */

static void ensure_rp_buffer(void)
{
    rp_status_t rp = {0};
    rp_manager_get_status(&rp);
    if (rp.remote_buffer_size_samples == FB4_RP_BUFFER_SIZE_SAMPLES &&
        rp.remote_buffer_high_water_samples == FB4_RP_BUFFER_HIGH_WATER_SAMPLES &&
        rp.remote_buffer_low_water_samples == FB4_RP_BUFFER_LOW_WATER_SAMPLES) {
        return;
    }
    esp_err_t ret = rp_manager_set_buffer_config(FB4_RP_BUFFER_SIZE_SAMPLES,
                                                FB4_RP_BUFFER_HIGH_WATER_SAMPLES,
                                                FB4_RP_BUFFER_LOW_WATER_SAMPLES);
    if (ret != ESP_OK) {
        ESP_LOGW(TAG, "RP buffer config failed: %s", esp_err_to_name(ret));
    }
}

static void output_stop(void)
{
    s_streaming = false;
    s_clear_request = true;
    rp_manager_output_force_stop();
    if (s_feed_task) {
        xTaskNotifyGive(s_feed_task);
    }
}

static void set_rate(uint32_t pps)
{
    if (pps == 0 || pps == s_rate) {
        return;
    }
    uint32_t applied = 0;
    if (rp_manager_set_rate_applied(pps, &applied) == ESP_OK) {
        s_rate = pps;
        portENTER_CRITICAL(&s_status_mux);
        s_status.pps = applied;
        portEXIT_CRITICAL(&s_status_mux);
    }
}

static esp_err_t send_packet(void)
{
    esp_err_t ret = rp_manager_send_samples_packet(
        (const int16_t (*)[RP_SAMPLE_CHANNELS])s_feed_packet);
    if (ret != ESP_OK) {
        return ret;
    }
    protocol_stream_stats_add_samples(PROTOCOL_STREAM_FB4, RP_STREAM_SAMPLES_PER_PACKET);
    if (!s_output_started && ++s_prefill_packets >= FB4_PREFILL_PACKETS) {
        ret = rp_manager_output_start();
        if (ret == ESP_OK) {
            s_output_started = true;
            rp_manager_set_realtime_streaming(true);
            ESP_LOGI(TAG, "Output started at %lu pps", (unsigned long)s_rate);
        } else {
            s_prefill_packets = 0;
        }
    }
    return ret;
}

static void feed_task(void *arg)
{
    (void)arg;
    int16_t hold[RP_SAMPLE_CHANNELS] = { 0, 0, INT16_MIN, INT16_MIN, INT16_MIN, INT16_MIN, INT16_MIN, INT16_MIN };
    uint32_t pos = 0;

    while (true) {
        if (s_clear_request || !s_streaming) {
            if (s_clear_request || s_output_started) {
                s_clear_request = false;
                queue_clear();
                pos = 0;
                if (s_output_started) {
                    s_output_started = false;
                    rp_manager_set_realtime_streaming(false);
                }
                s_prefill_packets = 0;
                s_rate = 0;
                for (int c = 2; c < RP_SAMPLE_CHANNELS; c++) {
                    hold[c] = INT16_MIN;
                }
            }
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(20));
            continue;
        }
        if (s_playing < 0) {
            if (!queue_next()) {
                ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(2));
                continue;
            }
            pos = 0;
        }

        uint32_t next_rate = s_slots[s_playing].pps;
        for (uint32_t i = 0; i < RP_STREAM_SAMPLES_PER_PACKET; i++) {
            fb4_slot_t *slot = &s_slots[s_playing];
            if (pos >= slot->count) {
                if (queue_next()) {
                    slot = &s_slots[s_playing];
                    pos = 0;
                    if (i == 0) {
                        next_rate = slot->pps;
                    }
                } else if (slot->repeat) {
                    pos = 0;
                }
            }
            if (pos < slot->count) {
                memcpy(s_feed_packet[i], slot->samples[pos++], sizeof(hold));
                hold[0] = s_feed_packet[i][0];
                hold[1] = s_feed_packet[i][1];
            } else {
                /* Not repeatable and nothing new yet: park dark at the last position. */
                memcpy(s_feed_packet[i], hold, sizeof(hold));
            }
        }
        set_rate(next_rate);
        if (send_packet() != ESP_OK) {
            vTaskDelay(pdMS_TO_TICKS(2));
        }
    }
}

/* ---- Key table --------------------------------------------------------- */

static bool load_key_table(int64_t now)
{
    if (s_table) {
        return true;
    }
    if (s_table_retry_us && now < s_table_retry_us) {
        return false;
    }
    s_table_retry_us = now + FB4_KEY_RETRY_US;

    FILE *f = fopen(SD_MOUNT_POINT "/" FB4_KEY_TABLE_FILE, "rb");
    if (!f) {
        ESP_LOGW(TAG, "No %s on the SD card: BEYOND can connect, but frames cannot be decoded",
                 FB4_KEY_TABLE_FILE);
        return false;
    }
    uint8_t *buf = heap_caps_malloc(FB4_TABLE_BYTES, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!buf) {
        buf = heap_caps_malloc(FB4_TABLE_BYTES, MALLOC_CAP_8BIT);
    }
    size_t n = 0;
    if (buf) {
        n = fread(buf, 1, FB4_TABLE_BYTES, f);
    }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fclose(f);
    if (!buf || n != FB4_TABLE_BYTES || (size != 16384 && size != 32768)) {
        ESP_LOGE(TAG, "%s must be 16384 or 32768 bytes (got %ld)", FB4_KEY_TABLE_FILE, size);
        free(buf);
        return false;
    }
    s_table = buf;
    portENTER_CRITICAL(&s_status_mux);
    s_status.key_table_loaded = true;
    portEXIT_CRITICAL(&s_status_mux);
    ESP_LOGI(TAG, "Loaded the FB4 key table from the SD card");
    return true;
}

/* ---- TCP session ------------------------------------------------------- */

static uint8_t *s_msg;          /* FB4_MAX_MESSAGE, PSRAM */
static fb4_session_t s_session;
static int64_t s_rtc_offset_s;  /* survives reconnects, like a board RTC */

static bool send_all(int sock, const uint8_t *data, size_t len)
{
    while (len) {
        int n = send(sock, data, len, 0);
        if (n <= 0) {
            return false;
        }
        data += n;
        len -= (size_t)n;
    }
    return true;
}

static void handle_display(int sock, const uint8_t *msg_header, uint8_t *body, size_t body_len, int64_t now)
{
    fb4_header_t h;
    fb4_header_read(msg_header, &h);

    uint8_t receipt[FB4_RECEIPT_BYTES];
    size_t receipt_len = fb4_session_receipt(&s_session, &h, now, receipt);

    if (!s_session.key_valid) {
        portENTER_CRITICAL(&s_status_mux);
        s_status.frames_undecodable++;
        portEXIT_CRITICAL(&s_status_mux);
    } else {
        uint8_t *plain = NULL;
        size_t plain_len = 0;
        int idx = queue_acquire();
        int ret = idx < 0 ? FB4_ERR_SINK
                          : fb4_unwrap_display(s_session.key, h.id, h.time, body, body_len, &plain, &plain_len);
        fb4_frame_info_t info = {0};
        if (ret == FB4_OK) {
            fb4_slot_t *slot = &s_slots[idx];
            slot->count = 0;
            decode_ctx_t ctx = { slot, (h.flags & FB4_FRAME_SHUTTER_OPEN) != 0 };
            fb4_point_sink_t sink = { sink_section, sink_point, &ctx };
            ret = fb4_decode_points(plain, plain_len, &sink, &info);
            if (ret == FB4_ERR_SINK) {
                portENTER_CRITICAL(&s_status_mux);
                s_status.frames_oversize++;
                portEXIT_CRITICAL(&s_status_mux);
            }
        }
        if (ret == FB4_OK && s_slots[idx].count > 0) {
            fb4_slot_t *slot = &s_slots[idx];
            slot->pps = info.first_pps;
            slot->repeat = (h.flags & FB4_FRAME_ALLOW_REPEAT) != 0;
            queue_publish(idx);
            if (!s_streaming) {
                s_streaming = true;
                if (s_feed_task) {
                    xTaskNotifyGive(s_feed_task);
                }
            }
            portENTER_CRITICAL(&s_status_mux);
            s_status.frames++;
            portEXIT_CRITICAL(&s_status_mux);
        } else {
            if (idx >= 0) {
                queue_release(idx);
            }
            if (ret != FB4_OK && ret != FB4_ERR_SINK) {
                portENTER_CRITICAL(&s_status_mux);
                s_status.frames_undecodable++;
                portEXIT_CRITICAL(&s_status_mux);
                ESP_LOGD(TAG, "E02 %08lx not decoded (%d)", (unsigned long)h.id, ret);
            }
        }
    }

    if (receipt_len) {
        send_all(sock, receipt, receipt_len);
    }
}

static void process_message(int sock, size_t len, int64_t now)
{
    static uint8_t reply[FB4_REPLY_BYTES];
    size_t reply_len = 0;
    fb4_header_t h;
    fb4_header_read(s_msg, &h);

    const uint8_t *table = NULL;
    if (h.cmd == FB4_CMD_HELLO && load_key_table(now)) {
        table = s_table;
    }
    s_session.rtc_offset_s = s_rtc_offset_s;
    fb4_event_t ev = fb4_session_handle(&s_session, s_msg, len, table, now, reply, sizeof(reply), &reply_len);
    s_rtc_offset_s = s_session.rtc_offset_s;
    if (reply_len && !send_all(sock, reply, reply_len)) {
        return;
    }

    switch (ev) {
    case FB4_EVENT_HELLO:
        output_stop();
        ESP_LOGI(TAG, "HELLO: serial %lu, firmware %u.%u.%u, display key %s",
                 (unsigned long)s_identity.serial, s_identity.fw_major, s_identity.fw_minor,
                 s_identity.fw_build, s_session.key_valid ? "ready" : "unavailable (no key table)");
        portENTER_CRITICAL(&s_status_mux);
        s_status.sessions++;
        portEXIT_CRITICAL(&s_status_mux);
        break;
    case FB4_EVENT_OUTPUT_ON:
        ensure_rp_buffer();
        ESP_LOGI(TAG, "Output enabled");
        break;
    case FB4_EVENT_OUTPUT_OFF:
        output_stop();
        ESP_LOGI(TAG, "Output disabled (blackout)");
        break;
    case FB4_EVENT_DISPLAY:
        if (s_session.output_enabled) {
            handle_display(sock, s_msg, s_msg + FB4_HEADER_BYTES, len - FB4_HEADER_BYTES, now);
        }
        break;
    default:
        break;
    }
    portENTER_CRITICAL(&s_status_mux);
    s_status.output_enabled = s_session.output_enabled;
    s_status.unanswered = s_session.unanswered;
    portEXIT_CRITICAL(&s_status_mux);
}

static void close_client(int *client, const char *why)
{
    if (*client < 0) {
        return;
    }
    close(*client);
    *client = -1;
    output_stop();
    s_session.hello = false;
    s_session.output_enabled = false;
    portENTER_CRITICAL(&s_status_mux);
    s_status.connected = false;
    s_status.output_enabled = false;
    portEXIT_CRITICAL(&s_status_mux);
    ESP_LOGI(TAG, "Session closed: %s", why);
}

static void tcp_task(void *arg)
{
    (void)arg;
    int listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener < 0) {
        ESP_LOGE(TAG, "TCP socket failed");
        vTaskDelete(NULL);
        return;
    }
    int one = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(FB4_PROTOCOL_TCP_PORT),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(listener, 2) != 0) {
        ESP_LOGE(TAG, "TCP bind/listen failed on port %d", FB4_PROTOCOL_TCP_PORT);
        close(listener);
        vTaskDelete(NULL);
        return;
    }
    ESP_LOGI(TAG, "FB4 session server on TCP %d", FB4_PROTOCOL_TCP_PORT);

    int client = -1;
    size_t have = 0, want = FB4_HEADER_BYTES, skip = 0;
    int64_t last_rx = 0, last_frame = 0;
    static uint8_t scratch[1024];

    while (true) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(listener, &rd);
        int maxfd = listener;
        if (client >= 0) {
            FD_SET(client, &rd);
            maxfd = client > maxfd ? client : maxfd;
        }
        struct timeval tv = { .tv_sec = 0, .tv_usec = 100000 };
        int ready = select(maxfd + 1, &rd, NULL, NULL, &tv);
        int64_t now = esp_timer_get_time();

        if (ready > 0 && FD_ISSET(listener, &rd)) {
            struct sockaddr_in from;
            socklen_t from_len = sizeof(from);
            int s = accept(listener, (struct sockaddr *)&from, &from_len);
            if (s >= 0) {
                /* BEYOND reconnects after a restart; the newest connection wins. */
                close_client(&client, "replaced by a new connection");
                client = s;
                setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                struct timeval stv = { .tv_sec = 1, .tv_usec = 0 };
                setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
                fb4_session_init(&s_session, &s_identity, now);
                have = 0;
                want = FB4_HEADER_BYTES;
                skip = 0;
                last_rx = now;
                last_frame = now;
                s_host_ip = from.sin_addr.s_addr;
                portENTER_CRITICAL(&s_status_mux);
                s_status.connected = true;
                inet_ntoa_r(from.sin_addr, s_status.host, sizeof(s_status.host));
                portEXIT_CRITICAL(&s_status_mux);
                ESP_LOGI(TAG, "BEYOND connected from %s", inet_ntoa(from.sin_addr));
            }
        }

        if (client >= 0 && ready > 0 && FD_ISSET(client, &rd)) {
            int n;
            if (skip) {
                n = recv(client, scratch, skip < sizeof(scratch) ? skip : sizeof(scratch), 0);
                if (n > 0) {
                    skip -= (size_t)n;
                }
            } else {
                n = recv(client, s_msg + have, want - have, 0);
                if (n > 0) {
                    have += (size_t)n;
                }
            }
            if (n <= 0) {
                close_client(&client, n == 0 ? "closed by BEYOND" : "receive error");
                continue;
            }
            last_rx = now;
            if (!skip && have == want) {
                if (want == FB4_HEADER_BYTES) {
                    fb4_header_t h;
                    fb4_header_read(s_msg, &h);
                    if (h.tag != FB4_TAG || h.len < FB4_HEADER_BYTES || h.len > FB4_MAX_DECLARED) {
                        close_client(&client, "invalid FB40 framing");
                        continue;
                    }
                    if (h.len > FB4_MAX_MESSAGE) {
                        ESP_LOGW(TAG, "Skipping %lu-byte command %04x", (unsigned long)h.len, h.cmd);
                        skip = h.len - FB4_HEADER_BYTES;
                        have = 0;
                        portENTER_CRITICAL(&s_status_mux);
                        s_status.frames_oversize++;
                        portEXIT_CRITICAL(&s_status_mux);
                        continue;
                    }
                    want = h.len;
                }
                if (have == want) {
                    if (s_msg[4] == (FB4_CMD_DISPLAY & 0xff) && s_msg[5] == (FB4_CMD_DISPLAY >> 8)) {
                        last_frame = now;
                    }
                    process_message(client, want, now);
                    have = 0;
                    want = FB4_HEADER_BYTES;
                }
            }
        }

        if (client >= 0) {
            if (now - last_rx > FB4_IDLE_TIMEOUT_US) {
                close_client(&client, "idle timeout");
            } else if (s_streaming && now - last_frame > FB4_FRAME_TIMEOUT_US) {
                ESP_LOGW(TAG, "No frames for 1 s: blanking");
                output_stop();
            }
        }
    }
}

/* ---- Discovery --------------------------------------------------------- */

static void udp_task(void *arg)
{
    (void)arg;
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        ESP_LOGE(TAG, "UDP socket failed");
        vTaskDelete(NULL);
        return;
    }
    int one = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    struct timeval tv = { .tv_sec = 0, .tv_usec = 250000 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(FB4_PROTOCOL_UDP_PORT),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        ESP_LOGE(TAG, "UDP bind failed on port %d", FB4_PROTOCOL_UDP_PORT);
        close(sock);
        vTaskDelete(NULL);
        return;
    }
    ESP_LOGI(TAG, "FB4 discovery on UDP %d, serial %lu", FB4_PROTOCOL_UDP_PORT,
             (unsigned long)s_identity.serial);

    static uint8_t rx[1500];
    uint8_t beacon[FB4_BEACON_BYTES];
    uint32_t beacon_id = 0;
    int64_t next_beacon = 0, last_probe_reply = -FB4_PROBE_REPLY_GAP_US;

    while (true) {
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        int n = recvfrom(sock, rx, sizeof(rx), 0, (struct sockaddr *)&from, &from_len);
        int64_t now = esp_timer_get_time();

        if (n > 0 && fb4_is_discovery_probe(rx, (size_t)n)) {
            if (!s_status.connected) {
                s_host_ip = from.sin_addr.s_addr;
            }
            if (now - last_probe_reply >= FB4_PROBE_REPLY_GAP_US) {
                last_probe_reply = now;
                fb4_build_beacon(beacon, &s_identity, ++beacon_id);
                sendto(sock, beacon, sizeof(beacon), 0, (struct sockaddr *)&from, sizeof(from));
            }
        }

        if (now >= next_beacon) {
            /* The unsolicited identity alone makes BEYOND open the session. */
            next_beacon = now + FB4_BEACON_INTERVAL_US;
            struct sockaddr_in to = {
                .sin_family = AF_INET,
                .sin_port = htons(FB4_DISCOVERY_PORT),
                .sin_addr.s_addr = s_host_ip ? s_host_ip : htonl(INADDR_BROADCAST),
            };
            fb4_build_beacon(beacon, &s_identity, ++beacon_id);
            sendto(sock, beacon, sizeof(beacon), 0, (struct sockaddr *)&to, sizeof(to));
        }
    }
}

/* ---- Public API -------------------------------------------------------- */

esp_err_t fb4_protocol_start(void)
{
    if (s_status.running) {
        return ESP_OK;
    }

    uint8_t mac[6] = {0};
    esp_efuse_mac_get_default(mac);
    uint32_t low = ((uint32_t)mac[3] << 16) | ((uint32_t)mac[4] << 8) | mac[5];
    fb4_identity_default(&s_identity, FB4_SERIAL_MIN + low % (FB4_SERIAL_MAX - FB4_SERIAL_MIN + 1u));

    size_t slot_bytes = FB4_MAX_POINTS * RP_SAMPLE_CHANNELS * sizeof(int16_t);
    for (int i = 0; i < FB4_SLOTS; i++) {
        if (!s_slots[i].samples) {
            s_slots[i].samples = heap_caps_malloc(slot_bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
            if (!s_slots[i].samples) {
                ESP_LOGE(TAG, "No memory for frame slot %d (%u bytes)", i, (unsigned)slot_bytes);
                return ESP_ERR_NO_MEM;
            }
        }
    }
    if (!s_msg) {
        s_msg = heap_caps_malloc(FB4_MAX_MESSAGE, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!s_msg) {
            return ESP_ERR_NO_MEM;
        }
    }
    queue_clear();

    load_key_table(esp_timer_get_time());

    portENTER_CRITICAL(&s_status_mux);
    s_status.running = true;
    s_status.serial = s_identity.serial;
    portEXIT_CRITICAL(&s_status_mux);

    if (xTaskCreatePinnedToCore(feed_task, "fb4_feed", FB4_STACK_FEED, NULL,
                                FB4_FEED_TASK_PRIORITY, &s_feed_task, FB4_FEED_TASK_CORE) != pdPASS ||
        xTaskCreatePinnedToCore(tcp_task, "fb4_tcp", FB4_STACK_TCP, NULL, 8, NULL, 0) != pdPASS ||
        xTaskCreatePinnedToCore(udp_task, "fb4_udp", FB4_STACK_UDP, NULL, 5, NULL, 0) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

void fb4_protocol_stop(void)
{
    if (!s_status.running) {
        return;
    }
    s_session.output_enabled = false;
    output_stop();
}

void fb4_protocol_get_status(fb4_status_t *status)
{
    portENTER_CRITICAL(&s_status_mux);
    *status = s_status;
    portEXIT_CRITICAL(&s_status_mux);
}
