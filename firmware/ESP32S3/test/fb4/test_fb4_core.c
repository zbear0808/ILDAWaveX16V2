/*
   Host test for fb4_core.c. From this directory:
     cc -std=c99 -Wall -Wextra -I../../main test_fb4_core.c ../../main/fb4_core.c -o test_fb4_core
     ./test_fb4_core
*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fb4_core.h"
#include "fb4_vectors.h"

static int s_failures;

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); s_failures++; } \
} while (0)

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint8_t s_table[FB4_TABLE_BYTES];

static void make_mock_table(void)
{
    for (unsigned i = 0; i < 8192; i++) {
        uint16_t w = (uint16_t)((0x31d7u * i + 0x4256u) & 0xffffu);
        s_table[2 * i] = (uint8_t)w;
        s_table[2 * i + 1] = (uint8_t)(w >> 8);
    }
}

static void test_des_known_answer(void)
{
    /* FIPS 81 / classic worked example. */
    const uint8_t key[8] = { 0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1 };
    const uint8_t cipher[8] = { 0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05 };
    const uint8_t plain[8] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
    uint8_t out[8];
    fb4_des_decrypt_block(key, cipher, out);
    CHECK(memcmp(out, plain, 8) == 0);
}

typedef struct {
    fb4_point_t pts[16];
    uint32_t pps[4];
    int n, sections;
} collect_t;

static bool on_section(void *ctx, uint32_t pps, uint8_t shift)
{
    collect_t *c = ctx;
    (void)shift;
    if (c->sections < 4) {
        c->pps[c->sections] = pps;
    }
    c->sections++;
    return true;
}

static bool on_point(void *ctx, const fb4_point_t *p)
{
    collect_t *c = ctx;
    if (c->n >= 16) {
        return false;
    }
    c->pts[c->n++] = *p;
    return true;
}

static void test_generated_frame(void)
{
    uint8_t key[8];
    fb4_session_key(s_table, VEC_TOKEN, 0, key);
    CHECK(memcmp(key, VEC_SESSION_KEY, 8) == 0);

    uint8_t body[sizeof(VEC_BODY)];
    memcpy(body, VEC_BODY, sizeof(body));
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    CHECK(fb4_unwrap_display(key, VEC_PACKET_ID, VEC_TIME_BITS, body, sizeof(body), &plain, &plain_len) == FB4_OK);
    CHECK(plain_len == VEC_PLAIN_LEN);
    CHECK(plain && memcmp(plain, VEC_PLAIN, VEC_PLAIN_LEN) == 0);

    collect_t c = {0};
    fb4_point_sink_t sink = { on_section, on_point, &c };
    fb4_frame_info_t info;
    CHECK(fb4_decode_points(VEC_PLAIN, VEC_PLAIN_LEN, &sink, &info) == FB4_OK);
    int expected = (int)(sizeof(VEC_POINTS) / sizeof(VEC_POINTS[0]));
    CHECK(c.n == expected && info.points == (uint32_t)expected);
    CHECK(c.sections == 2 && c.pps[0] == VEC_SECTION_PPS[0] && c.pps[1] == VEC_SECTION_PPS[1]);
    CHECK(info.first_pps == 30000 && info.first_color_shift == 3);
    for (int i = 0; i < c.n && i < expected; i++) {
        const fb4_point_t *p = &c.pts[i];
        bool same = p->x == VEC_POINTS[i].x && p->y == VEC_POINTS[i].y && p->r == VEC_POINTS[i].r &&
                    p->g == VEC_POINTS[i].g && p->b == VEC_POINTS[i].b && p->c4 == VEC_POINTS[i].c4 &&
                    p->c5 == VEC_POINTS[i].c5 && p->c6 == VEC_POINTS[i].c6 && p->brush == VEC_POINTS[i].brush;
        if (!same) {
            printf("point %d differs\n", i);
        }
        CHECK(same);
    }

    /* A wrong key must not pass the padding check (with overwhelming probability). */
    memcpy(body, VEC_BODY, sizeof(body));
    key[0] ^= 0x10;
    CHECK(fb4_unwrap_display(key, VEC_PACKET_ID, VEC_TIME_BITS, body, sizeof(body), &plain, &plain_len) != FB4_OK);
}

static void test_mock_selftest_vector(void)
{
    /* proj-beyond-fb beyond58/fb4_mock/selftest.py: LibreSSL ciphertext, token 01234567, response 0. */
    uint8_t body[32] = {
        0x7c, 0xa1, 0x1e, 0x5b, 0x02, 0x07, 0xa5, 0xe9, 0xc9, 0x43, 0x96, 0xae, 0xe6, 0x6e, 0x64, 0x42,
        0x30, 0xb3, 0x44, 0x7c, 0x4a, 0xb9, 0x7f, 0xfd, 0x6c, 0x42, 0x7f, 0x9d, 0x96, 0x7d, 0x53, 0x76,
    };
    uint8_t key[8];
    fb4_session_key(s_table, 0x01234567u, 0, key);
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    CHECK(fb4_unwrap_display(key, 0x92345678u, 0x112233446abcde01ull, body, sizeof(body), &plain, &plain_len) == FB4_OK);
    collect_t c = {0};
    fb4_point_sink_t sink = { on_section, on_point, &c };
    CHECK(plain && fb4_decode_points(plain, plain_len, &sink, NULL) == FB4_OK);
    CHECK(c.n == 1 && c.sections == 1 && c.pps[0] == 30000);
    CHECK(c.pts[0].x == 0x8001 && c.pts[0].y == 0x7ffe);
    CHECK(c.pts[0].r == 0x11 && c.pts[0].g == 0x22 && c.pts[0].b == 0x33);
}

static void test_decoder_rejects(void)
{
    const uint8_t no_end[] = { 0x81, 0, 1, 0, 0x30, 0x75, 0, 0, 0x00 };
    const uint8_t bad_count[] = { 0x81, 0, 2, 0, 0x30, 0x75, 0, 0, 0x00, 0x84 };
    const uint8_t before_section[] = { 0x00, 0x84 };
    const uint8_t unknown_tag[] = { 0x81, 0, 0, 0, 0x30, 0x75, 0, 0, 0x87, 0x84 };
    const uint8_t trailing[] = { 0x84, 0x00 };
    const uint8_t empty[] = { 0x84 };
    CHECK(fb4_decode_points(no_end, sizeof(no_end), NULL, NULL) == FB4_ERR_NO_END);
    CHECK(fb4_decode_points(bad_count, sizeof(bad_count), NULL, NULL) == FB4_ERR_COUNT);
    CHECK(fb4_decode_points(before_section, sizeof(before_section), NULL, NULL) == FB4_ERR_NO_SECTION);
    CHECK(fb4_decode_points(unknown_tag, sizeof(unknown_tag), NULL, NULL) == FB4_ERR_TAG);
    CHECK(fb4_decode_points(trailing, sizeof(trailing), NULL, NULL) == FB4_ERR_TRAILING);
    CHECK(fb4_decode_points(empty, sizeof(empty), NULL, NULL) == FB4_OK);
}

static size_t command(uint8_t *out, uint16_t cmd, uint32_t id, uint64_t time, uint64_t exp,
                      const uint8_t *body, size_t n)
{
    fb4_header_write(out, cmd, 0, (uint32_t)(FB4_HEADER_BYTES + n), id, time, exp);
    if (n) {
        memcpy(out + FB4_HEADER_BYTES, body, n);
    }
    return FB4_HEADER_BYTES + n;
}

static void test_discovery(void)
{
    fb4_identity_t id;
    fb4_identity_default(&id, 512345);
    uint8_t beacon[FB4_BEACON_BYTES];
    CHECK(fb4_build_beacon(beacon, &id, 7) == 48);
    fb4_header_t h;
    fb4_header_read(beacon, &h);
    CHECK(h.tag == FB4_TAG && h.cmd == 0x8000 && h.len == 48 && h.id == 7);
    CHECK(rd32(beacon + 32) == FB4_DEVICE_FB4E && rd32(beacon + 36) == 512345);
    CHECK(beacon[44] == 0 && beacon[45] == 8 && (beacon[46] | (beacon[47] << 8)) == 1059);

    uint8_t probe[792] = {0};
    fb4_header_write(probe, 0x0001, 0, 32, 1, 0, 0);
    probe[0] = 0x0d; probe[1] = 0xbe;   /* BE0D tag */
    CHECK(fb4_is_discovery_probe(probe, 32));
    fb4_header_write(probe, 0x0000, 0, 792, 2, 0, 0);
    probe[0] = 0x0d; probe[1] = 0xbe;
    probe[32] = 1;
    CHECK(fb4_is_discovery_probe(probe, 792));
    probe[32] = 2;
    CHECK(!fb4_is_discovery_probe(probe, 792));
    CHECK(!fb4_is_discovery_probe(beacon, 48));

    fb4_identity_default(&id, 42);
    CHECK(id.serial >= FB4_SERIAL_MIN && id.serial <= FB4_SERIAL_MAX);
}

static void test_session(void)
{
    fb4_identity_t id;
    fb4_identity_default(&id, 500123);
    fb4_session_t s;
    fb4_session_init(&s, &id, 0);
    uint8_t msg[640], out[640];
    size_t n, out_len;

    /* Keepalive is answered even before HELLO; other commands are not. */
    n = command(msg, 0x0000, 5, 0, 0, NULL, 0);
    CHECK(fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len) == FB4_EVENT_NONE);
    CHECK(out_len == 32 && out[4] == 0x00 && out[5] == 0x80 && rd32(out + 12) == 5);
    n = command(msg, 0x0031, 6, 0, 0, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    CHECK(out_len == 0);

    uint8_t hello[FB4_HELLO_BODY_BYTES] = { 'D', 'N', 'Y', 'B' };
    hello[12] = 0x67; hello[13] = 0x45; hello[14] = 0x23; hello[15] = 0x01;
    n = command(msg, 0x0101, 1, 0, 0, hello, sizeof(hello));
    CHECK(fb4_session_handle(&s, msg, n, s_table, 1000, out, sizeof(out), &out_len) == FB4_EVENT_HELLO);
    CHECK(out_len == FB4_HELLO_REPLY_BYTES && out[4] == 0x01 && out[5] == 0x81 && rd32(out + 12) == 1);
    CHECK(rd32(out + 32) == FB4_DEVICE_FB4E && rd32(out + 32 + 20) == 500123 && rd32(out + 32 + 48) == 0);
    CHECK(out[32 + 12] == 0 && out[32 + 13] == 8);
    CHECK(s.key_valid && s.token == 0x01234567u);

    /* ACI query lists serial, firmware, build, 3300 and the scan rate. */
    n = command(msg, 0x0031, 2, 0, 0, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 2000, out, sizeof(out), &out_len);
    CHECK(out_len == 32 + 40 && out[4] == 0x31 && out[5] == 0x80);
    CHECK(rd32(out + 32) == 0xf011 && rd32(out + 36) == 500123 && rd32(out + 44) == 8);

    /* RTC date / time, then a date write moves the clock. */
    n = command(msg, 0x0A03, 3, 0, 0, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    CHECK(out_len == 32 && rd32(out + 16) == 2026 && rd32(out + 20) == 1 && rd32(out + 24) == 1);
    n = command(msg, 0x0A05, 4, 2030ull | (6ull << 32), 15, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    CHECK(out_len == 0);
    n = command(msg, 0x0A06, 5, 13ull | (14ull << 32), 15, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    n = command(msg, 0x0A03, 6, 0, 0, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    CHECK(rd32(out + 16) == 2030 && rd32(out + 20) == 6 && rd32(out + 24) == 15);
    n = command(msg, 0x0A04, 7, 0, 0, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    CHECK(rd32(out + 16) == 13 && rd32(out + 20) == 14 && rd32(out + 24) == 15);

    /* Clock owner write is echoed and read back. */
    n = command(msg, 0x0A0F, 8, 0x40E6000000000000ull, 0x450FC73600000003ull, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    CHECK(out_len == 32 && out[5] == 0x8A && out[4] == 0x0F);
    n = command(msg, 0x0A0E, 9, 0x450FC736u, 0, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    fb4_header_t h;
    fb4_header_read(out, &h);
    CHECK(h.cmd == 0x8A0E && h.time == 0x40E6000000000000ull && h.exp == 0x450FC73600000003ull);

    /* Peripheral slot 3: reported absent. */
    n = command(msg, 0x0D01, 10, 10, 3ull << 32, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    fb4_header_read(out, &h);
    CHECK(out_len == 32 && h.cmd == 0x8D01 && h.time == (10ull | (1ull << 32)) && h.exp == (3ull << 32));

    /* OTP and CPU-ID reads stay unanswered. */
    n = command(msg, 0x0A07, 11, 0x100, 0, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    CHECK(out_len == 0);
    n = command(msg, 0x0A08, 12, 0, 0, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    CHECK(out_len == 0);

    /* ACI writes: a correction property is stored and reported; others are read-only. */
    n = command(msg, 0x0030, 13, 0xf1bcull | (77ull << 32), 0, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    fb4_header_read(out, &h);
    CHECK(out_len == 32 && h.cmd == 0x8030 && h.time == 0);
    n = command(msg, 0x0030, 14, 0xf011ull | (1ull << 32), 0, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    fb4_header_read(out, &h);
    CHECK(h.time == 8);
    n = command(msg, 0x0031, 15, 0, 0, NULL, 0);
    fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len);
    CHECK(out_len == 32 + 48 && rd32(out + 72) == 0xf1bc && rd32(out + 76) == 77);

    /* Output on/off and display. */
    n = command(msg, 0x0002, 16, 0, 0, NULL, 0);
    CHECK(fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len) == FB4_EVENT_OUTPUT_ON);
    CHECK(s.output_enabled && out_len == 0);
    n = command(msg, 0x0E02, 17, 0, 0, VEC_BODY, sizeof(VEC_BODY));
    msg[6] = 0x03;  /* lit-frame flags */
    CHECK(fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len) == FB4_EVENT_DISPLAY);
    n = command(msg, 0x0001, 18, 0, 0, NULL, 0);
    CHECK(fb4_session_handle(&s, msg, n, s_table, 0, out, sizeof(out), &out_len) == FB4_EVENT_OUTPUT_OFF);

    /* Receipts: first immediately, then at most every 250 ms, with independent IDs. */
    fb4_header_t frame = { .id = 0x1234, .time = 0x0000000580000000ull };
    uint8_t receipt[FB4_RECEIPT_BYTES];
    CHECK(fb4_session_receipt(&s, &frame, 1000 + 1500000, receipt) == FB4_RECEIPT_BYTES);
    fb4_header_read(receipt, &h);
    CHECK(h.cmd == 0x8A0D && h.len == 80 && h.id == 0xD1000001u);
    CHECK(rd32(receipt + 32) == 0x1234 && rd32(receipt + 36) == 1 && rd32(receipt + 40) == 0x40000000u);
    CHECK(rd32(receipt + 44) == 5 && rd32(receipt + 48) == 0x80000000u && rd32(receipt + 76) == 0);
    CHECK(fb4_session_receipt(&s, &frame, 1000 + 1600000, receipt) == 0);
    CHECK(fb4_session_receipt(&s, &frame, 1000 + 1750000, receipt) == FB4_RECEIPT_BYTES);
}

int main(void)
{
    make_mock_table();
    test_des_known_answer();
    test_generated_frame();
    test_mock_selftest_vector();
    test_decoder_rejects();
    test_discovery();
    test_session();
    if (s_failures) {
        printf("%d check(s) failed\n", s_failures);
        return 1;
    }
    printf("PASS: fb4_core\n");
    return 0;
}
