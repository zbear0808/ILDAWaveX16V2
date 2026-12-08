#pragma once

/*
   Portable core of the FB4 (Pangolin FlashBack 4) receiver emulation.

   No ESP-IDF dependencies: framing, the HELLO/identity exchange, the control
   replies BEYOND 5.8 waits for during initialization, the E02 display
   unwrap and the point-record decoder. fb4_protocol.c adds the sockets and
   the RP2354 output. tests/fb4/ builds this file on a PC against vectors
   from the proj-beyond-fb Python receiver.

   Wire facts come from that project's BEYOND 5.8.0.2187/2193 traces and a
   recorded live session. Every value this device reports about itself is
   synthetic. It never answers the factory OTP (0A07) or CPU-ID (0A08) reads.
*/

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FB4_HEADER_BYTES 32u
#define FB4_TAG 0x0000FB40u
#define FB4_PROBE_TAG 0x0000BE0Du

#define FB4_TCP_PORT 3348
#define FB4_DISCOVERY_PORT 9022

#define FB4_BEACON_BYTES 48u
#define FB4_HELLO_BODY_BYTES 528u
#define FB4_IDENTITY_BODY_BYTES 580u
#define FB4_HELLO_REPLY_BYTES (FB4_HEADER_BYTES + FB4_IDENTITY_BODY_BYTES)
#define FB4_RECEIPT_BYTES (FB4_HEADER_BYTES + 48u)
#define FB4_TABLE_BYTES 16384u

#define FB4_CMD_KEEPALIVE 0x0000u
#define FB4_CMD_OUTPUT_OFF 0x0001u
#define FB4_CMD_OUTPUT_ON 0x0002u
#define FB4_CMD_HELLO 0x0101u
#define FB4_CMD_DISPLAY 0x0E02u
#define FB4_CMD_RECEIPT 0x8A0Du

/* E02 header flags. */
#define FB4_FRAME_SHUTTER_OPEN 0x0001u
#define FB4_FRAME_ALLOW_REPEAT 0x0002u

/* BEYOND 5.8 drops and blocks an FB4E reporting firmware above 0.8. */
#define FB4_DEVICE_FB4E 0x45344246u
#define FB4_FIRMWARE_MAJOR 0
#define FB4_FIRMWARE_MINOR 8
#define FB4_FIRMWARE_BUILD 1059
#define FB4_SERIAL_MIN 500000u
#define FB4_SERIAL_MAX 599999u

#define FB4_MAX_ACI_WRITES 16
#define FB4_MAX_REPLY_BYTES 256u  /* ACI reply with every stored write */

typedef struct {
    uint32_t tag;
    uint16_t cmd;
    uint16_t flags;
    uint32_t len;   /* includes the 32-byte header */
    uint32_t id;
    uint64_t time;  /* P0 | P1 << 32 */
    uint64_t exp;   /* P2 | P3 << 32 */
} fb4_header_t;

typedef struct {
    uint32_t serial;  /* 500000..599999 */
    uint8_t hw_major;
    uint8_t hw_minor;
    uint16_t hw_batch;
    uint8_t fw_major;
    uint8_t fw_minor;
    uint16_t fw_build;
    uint32_t max_scan_rate;
} fb4_identity_t;

void fb4_identity_default(fb4_identity_t *id, uint32_t serial);

void fb4_header_read(const uint8_t *p, fb4_header_t *h);
void fb4_header_write(uint8_t *p, uint16_t cmd, uint16_t flags, uint32_t total,
                      uint32_t id, uint64_t time, uint64_t exp);

/* Native BE0D/0000, 0001 or 0016 discovery probe, 32 or 792 bytes. */
bool fb4_is_discovery_probe(const uint8_t *data, size_t len);
/* The 48-byte FB40/8000 identity that makes BEYOND open TCP 3348. */
size_t fb4_build_beacon(uint8_t out[FB4_BEACON_BYTES], const fb4_identity_t *id, uint32_t packet_id);

/* ---- DES-CBC display unwrap ---------------------------------------- */

/* Base E02 key for this HELLO: table words selected by token ^ response ^ 0x21031971. */
void fb4_session_key(const uint8_t table[FB4_TABLE_BYTES], uint32_t token, uint32_t response,
                     uint8_t key[8]);

/*
   Decrypt an E02 body in place. body = 8-byte IV + whole DES blocks.
   On success *plain points into body and *plain_len is the record-stream
   length. Returns 0, or a negative value for a malformed body.
*/
int fb4_unwrap_display(const uint8_t session_key[8], uint32_t packet_id, uint64_t time_bits,
                       uint8_t *body, size_t body_len, uint8_t **plain, size_t *plain_len);

/* Single-block DES, exposed for the self-test. */
void fb4_des_decrypt_block(const uint8_t key[8], const uint8_t in[8], uint8_t out[8]);

/* ---- Point records --------------------------------------------------- */

typedef struct {
    uint16_t x;  /* offset binary: 0x8000 is the centre */
    uint16_t y;  /* offset binary, grows downward */
    uint8_t r, g, b;
    uint8_t c4, c5, c6;
    uint8_t brush;
} fb4_point_t;

typedef struct {
    /* Return false to abort decoding (for example, a full buffer). */
    bool (*section)(void *ctx, uint32_t pps, uint8_t color_shift);
    bool (*point)(void *ctx, const fb4_point_t *pt);
    void *ctx;
} fb4_point_sink_t;

typedef struct {
    uint32_t points;
    uint32_t sections;
    uint32_t first_pps;
    uint8_t first_color_shift;
} fb4_frame_info_t;

enum {
    FB4_OK = 0,
    FB4_ERR_TRUNCATED = -1,
    FB4_ERR_TAG = -2,
    FB4_ERR_NO_SECTION = -3,
    FB4_ERR_NO_END = -4,
    FB4_ERR_TRAILING = -5,
    FB4_ERR_COUNT = -6,
    FB4_ERR_SINK = -7,
    FB4_ERR_BODY = -8,
    FB4_ERR_PADDING = -9,
};

/* Decode one complete record stream (0x81 sections ... 0x84). */
int fb4_decode_points(const uint8_t *data, size_t len, const fb4_point_sink_t *sink,
                      fb4_frame_info_t *info);

/* ---- TCP session ----------------------------------------------------- */

typedef enum {
    FB4_EVENT_NONE = 0,
    FB4_EVENT_HELLO,
    FB4_EVENT_OUTPUT_ON,
    FB4_EVENT_OUTPUT_OFF,
    FB4_EVENT_DISPLAY,  /* E02: the caller unwraps and plays it */
} fb4_event_t;

typedef struct {
    uint32_t prop;
    uint32_t value;
} fb4_aci_t;

typedef struct {
    fb4_identity_t identity;
    bool hello;
    bool output_enabled;
    uint32_t token;
    uint8_t key[8];
    bool key_valid;
    uint32_t report_id;
    int64_t connected_us;
    int64_t last_receipt_us;
    int64_t rtc_offset_s;   /* added to the board clock (2026-01-01 + uptime) */
    uint64_t clock_stamp;   /* last 0A0F P0/P1 */
    uint64_t clock_owner;   /* last 0A0F P2/P3 */
    fb4_aci_t aci[FB4_MAX_ACI_WRITES];
    int aci_count;
    uint32_t unanswered;
} fb4_session_t;

void fb4_session_init(fb4_session_t *s, const fb4_identity_t *id, int64_t now_us);

/*
   Handle one framed message (header + body). Writes at most one reply to
   out (FB4_HELLO_REPLY_BYTES or FB4_MAX_REPLY_BYTES, whichever is larger)
   and sets *out_len (0 = no reply). table may be NULL until the operator
   supplies it; HELLO is still answered but no display key is derived.
*/
fb4_event_t fb4_session_handle(fb4_session_t *s, const uint8_t *msg, size_t len,
                               const uint8_t *table, int64_t now_us,
                               uint8_t *out, size_t out_cap, size_t *out_len);

/*
   Periodic receipt after a decoded E02 (at most every 250 ms). Returns the
   reply length, or 0 when none is due. During streaming BEYOND sends no
   keepalives; these receipts are what keep the session open.
*/
size_t fb4_session_receipt(fb4_session_t *s, const fb4_header_t *frame, int64_t now_us,
                           uint8_t out[FB4_RECEIPT_BYTES]);
