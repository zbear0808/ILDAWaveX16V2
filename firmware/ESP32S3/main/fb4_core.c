#include "fb4_core.h"

#include <string.h>

/* ---- Little-endian helpers ------------------------------------------- */

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }
static inline void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static inline void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static inline void wr64(uint8_t *p, uint64_t v) { wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32)); }

void fb4_header_read(const uint8_t *p, fb4_header_t *h)
{
    h->tag = rd32(p);
    h->cmd = rd16(p + 4);
    h->flags = rd16(p + 6);
    h->len = rd32(p + 8);
    h->id = rd32(p + 12);
    h->time = rd64(p + 16);
    h->exp = rd64(p + 24);
}

void fb4_header_write(uint8_t *p, uint16_t cmd, uint16_t flags, uint32_t total,
                      uint32_t id, uint64_t time, uint64_t exp)
{
    wr32(p, FB4_TAG);
    wr16(p + 4, cmd);
    wr16(p + 6, flags);
    wr32(p + 8, total);
    wr32(p + 12, id);
    wr64(p + 16, time);
    wr64(p + 24, exp);
}

void fb4_identity_default(fb4_identity_t *id, uint32_t serial)
{
    memset(id, 0, sizeof(*id));
    if (serial < FB4_SERIAL_MIN || serial > FB4_SERIAL_MAX) {
        serial = FB4_SERIAL_MIN + serial % (FB4_SERIAL_MAX - FB4_SERIAL_MIN + 1u);
    }
    id->serial = serial;
    id->hw_major = 1;
    id->hw_minor = 0;
    id->fw_major = FB4_FIRMWARE_MAJOR;
    id->fw_minor = FB4_FIRMWARE_MINOR;
    id->fw_build = FB4_FIRMWARE_BUILD;
    id->max_scan_rate = 60000;
}

bool fb4_is_discovery_probe(const uint8_t *data, size_t len)
{
    if (len != FB4_HEADER_BYTES && len != FB4_HEADER_BYTES + 760u) {
        return false;
    }
    fb4_header_t h;
    fb4_header_read(data, &h);
    if (h.tag != FB4_PROBE_TAG || (h.cmd != 0x0000 && h.cmd != 0x0001 && h.cmd != 0x0016)) {
        return false;
    }
    if (h.len != len) {
        return false;
    }
    return len == FB4_HEADER_BYTES || rd16(data + FB4_HEADER_BYTES) == 1;
}

size_t fb4_build_beacon(uint8_t out[FB4_BEACON_BYTES], const fb4_identity_t *id, uint32_t packet_id)
{
    fb4_header_write(out, 0x8000, 0, FB4_BEACON_BYTES, packet_id, 0, 0);
    uint8_t *p = out + FB4_HEADER_BYTES;
    wr32(p, FB4_DEVICE_FB4E);
    wr32(p + 4, id->serial);
    p[8] = id->hw_major;
    p[9] = id->hw_minor;
    wr16(p + 10, id->hw_batch);
    p[12] = id->fw_major;
    p[13] = id->fw_minor;
    wr16(p + 14, id->fw_build);
    return FB4_BEACON_BYTES;
}

static size_t build_identity_reply(uint8_t *out, const fb4_identity_t *id, uint32_t packet_id)
{
    fb4_header_write(out, 0x8101, 0, FB4_HELLO_REPLY_BYTES, packet_id, 0, 0);
    uint8_t *p = out + FB4_HEADER_BYTES;
    memset(p, 0, FB4_IDENTITY_BODY_BYTES);
    wr32(p, FB4_DEVICE_FB4E);
    p[4] = id->hw_major;
    p[5] = id->hw_minor;
    wr16(p + 6, id->hw_batch);
    wr16(p + 8, 2026); p[10] = 1; p[11] = 1;   /* synthetic hardware date */
    p[12] = id->fw_major;
    p[13] = id->fw_minor;
    wr16(p + 14, id->fw_build);
    wr16(p + 16, 2026); p[18] = 1; p[19] = 1;  /* synthetic firmware date */
    wr32(p + 20, id->serial);
    wr32(p + 24, 65536);   /* FIFO size, units unresolved */
    wr32(p + 28, 0);       /* minimum gap time */
    wr32(p + 32, 1000);    /* minimum scan rate */
    wr32(p + 36, 0);       /* maximum gap time */
    wr32(p + 40, id->max_scan_rate);
    p[44] = 16;            /* axis resolution */
    p[45] = 8;             /* colour resolution */
    p[46] = 8;             /* intensity resolution */
    p[47] = 3;             /* colours supported */
    /* +48 session response stays zero; +52..579 opaque zeros. */
    return FB4_HELLO_REPLY_BYTES;
}

/* ---- DES (FIPS 46-3), decryption only --------------------------------- */

static const uint8_t DES_IP[64] = {
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
};
static const uint8_t DES_FP[64] = {
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
};
static const uint8_t DES_P[32] = {
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
};
static const uint8_t DES_PC1[56] = {
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
};
static const uint8_t DES_PC2[48] = {
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
};
static const uint8_t DES_SHIFTS[16] = { 1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1 };
static const uint8_t DES_S[8][64] = {
    { 14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
      0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
      4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
      15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13 },
    { 15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
      3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
      0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
      13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9 },
    { 10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
      13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
      13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
      1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12 },
    { 7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
      13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
      10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
      3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14 },
    { 2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
      14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
      4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
      11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3 },
    { 12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
      10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
      9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
      4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13 },
    { 4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
      13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
      1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
      6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12 },
    { 13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
      1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
      7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
      2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11 },
};

/* Bit j of the output (MSB first) is bit table[j] of the in_bits-wide input. */
static uint64_t permute(uint64_t in, int in_bits, const uint8_t *table, int n)
{
    uint64_t out = 0;
    for (int j = 0; j < n; j++) {
        out = (out << 1) | ((in >> (in_bits - table[j])) & 1u);
    }
    return out;
}

/* Derived lookup tables: initial/final permutation by nibble, S-box + P by six-bit group. */
static uint64_t s_ip[16][16];
static uint64_t s_fp[16][16];
static uint32_t s_sp[8][64];
static bool s_des_ready;

static void des_init(void)
{
    if (s_des_ready) {
        return;
    }
    for (int k = 0; k < 16; k++) {
        for (int v = 0; v < 16; v++) {
            uint64_t bits = (uint64_t)v << (60 - 4 * k);
            s_ip[k][v] = permute(bits, 64, DES_IP, 64);
            s_fp[k][v] = permute(bits, 64, DES_FP, 64);
        }
    }
    for (int i = 0; i < 8; i++) {
        for (int v = 0; v < 64; v++) {
            int row = ((v >> 4) & 2) | (v & 1);
            int col = (v >> 1) & 0xf;
            uint64_t s = (uint64_t)DES_S[i][row * 16 + col] << (28 - 4 * i);
            s_sp[i][v] = (uint32_t)permute(s, 32, DES_P, 32);
        }
    }
    s_des_ready = true;
}

static inline uint64_t nibble_permute(uint64_t (*tab)[16], uint64_t x)
{
    uint64_t out = 0;
    for (int k = 0; k < 16; k++) {
        out |= tab[k][(x >> (60 - 4 * k)) & 0xf];
    }
    return out;
}

static inline uint64_t be64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

static inline void put_be64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

typedef struct {
    uint8_t k[16][8];  /* six-bit subkey groups, round order */
} des_schedule_t;

static void des_schedule(const uint8_t key[8], des_schedule_t *ks)
{
    des_init();
    uint64_t cd = permute(be64(key), 64, DES_PC1, 56);
    uint32_t c = (uint32_t)(cd >> 28) & 0x0fffffffu;
    uint32_t d = (uint32_t)cd & 0x0fffffffu;
    for (int r = 0; r < 16; r++) {
        int n = DES_SHIFTS[r];
        c = ((c << n) | (c >> (28 - n))) & 0x0fffffffu;
        d = ((d << n) | (d >> (28 - n))) & 0x0fffffffu;
        uint64_t sub = permute(((uint64_t)c << 28) | d, 56, DES_PC2, 48);
        for (int i = 0; i < 8; i++) {
            ks->k[r][i] = (uint8_t)((sub >> (42 - 6 * i)) & 0x3f);
        }
    }
}

static inline uint32_t des_f(uint32_t r, const uint8_t *k)
{
    /* E expansion: 34 bits = R32, R1..R32, R1; group i is bits 4i..4i+5. */
    uint64_t e = ((uint64_t)(r & 1u) << 33) | ((uint64_t)r << 1) | (r >> 31);
    uint32_t f = 0;
    for (int i = 0; i < 8; i++) {
        f |= s_sp[i][((e >> (28 - 4 * i)) & 0x3f) ^ k[i]];
    }
    return f;
}

static uint64_t des_decrypt64(const des_schedule_t *ks, uint64_t block)
{
    uint64_t x = nibble_permute(s_ip, block);
    uint32_t l = (uint32_t)(x >> 32);
    uint32_t r = (uint32_t)x;
    for (int round = 15; round >= 0; round--) {
        uint32_t t = l ^ des_f(r, ks->k[round]);
        l = r;
        r = t;
    }
    return nibble_permute(s_fp, ((uint64_t)r << 32) | l);
}

void fb4_des_decrypt_block(const uint8_t key[8], const uint8_t in[8], uint8_t out[8])
{
    des_schedule_t ks;
    des_schedule(key, &ks);
    put_be64(out, des_decrypt64(&ks, be64(in)));
}

void fb4_session_key(const uint8_t table[FB4_TABLE_BYTES], uint32_t token, uint32_t response,
                     uint8_t key[8])
{
    /* E02 setup at 0x134BB60: the shifts are cumulative from the mixed value. */
    static const uint8_t shifts[4] = { 0, 1, 3, 6 };
    uint32_t v = token ^ response ^ 0x21031971u;
    for (int k = 0; k < 4; k++) {
        uint32_t index = (v >> shifts[k]) & 0x1fffu;
        uint16_t word = (uint16_t)(rd16(table + 2u * index) ^ index ^ 0xaaaau);
        wr16(key + 2 * k, word);
    }
}

int fb4_unwrap_display(const uint8_t session_key[8], uint32_t packet_id, uint64_t time_bits,
                       uint8_t *body, size_t body_len, uint8_t **plain, size_t *plain_len)
{
    if (body_len < 16 || body_len % 8) {
        return FB4_ERR_BODY;
    }
    /* 0x134BD60 mixes the stored MSG_TIME and MSG_ID into the session key. */
    uint8_t key[8];
    wr64(key, rd64(session_key) ^ time_bits ^ ((uint64_t)packet_id << 32));
    des_schedule_t ks;
    des_schedule(key, &ks);

    uint64_t prev = be64(body);
    for (size_t off = 8; off < body_len; off += 8) {
        uint64_t c = be64(body + off);
        put_be64(body + off, des_decrypt64(&ks, c) ^ prev);
        prev = c;
    }

    uint8_t *p = body + 8;
    size_t n = body_len - 8;
    /* 0x13497FB: the last byte counts the data bytes in the final block; the rest are zero. */
    uint8_t remaining = p[n - 1];
    if (remaining > 7) {
        return FB4_ERR_PADDING;
    }
    size_t end = n - 8 + remaining;
    for (size_t i = end; i < n - 1; i++) {
        if (p[i]) {
            return FB4_ERR_PADDING;
        }
    }
    *plain = p;
    *plain_len = end;
    return FB4_OK;
}

/* ---- Point records ---------------------------------------------------- */

int fb4_decode_points(const uint8_t *data, size_t len, const fb4_point_sink_t *sink,
                      fb4_frame_info_t *info)
{
    fb4_frame_info_t local = {0};
    fb4_point_t pt = {0};
    bool have_section = false;
    bool counts_agree = true;
    uint16_t declared = 0;
    size_t pos = 0;

#define NEED(n) do { if (len - pos < (size_t)(n)) return FB4_ERR_TRUNCATED; } while (0)

    while (pos < len) {
        uint8_t tag = data[pos++];

        if (tag == 0x81) {
            NEED(7);
            uint8_t shift = data[pos];
            uint16_t count = rd16(data + pos + 1);
            uint32_t pps = rd32(data + pos + 3);
            pos += 7;
            if (local.sections == 0) {
                declared = count;
                local.first_pps = pps;
                local.first_color_shift = shift;
            } else if (count != declared) {
                counts_agree = false;
            }
            local.sections++;
            have_section = true;
            if (sink && sink->section && !sink->section(sink->ctx, pps, shift)) {
                return FB4_ERR_SINK;
            }
            continue;
        }
        if (tag == 0x84) {
            if (pos != len) {
                return FB4_ERR_TRAILING;
            }
            /* Every section declares the low word of the whole update's count. */
            if (local.sections && (!counts_agree || declared != (uint16_t)local.points)) {
                return FB4_ERR_COUNT;
            }
            if (info) {
                *info = local;
            }
            return FB4_OK;
        }
        if (tag == 0x82) { NEED(7); pos += 7; continue; }
        if (tag == 0x83) { NEED(1); size_t n = data[pos++]; NEED(n); pos += n; continue; }
        if (tag == 0x85) { NEED(4); pos += 4; continue; }
        if (tag == 0x86) { NEED(1); pt.brush = data[pos++]; continue; }
        if (tag & 0x80) {
            return FB4_ERR_TAG;
        }
        if (!have_section) {
            return FB4_ERR_NO_SECTION;
        }
        /* 0x13323F1..0x13324A9: group order is not bit order. */
        if (tag & 0x10) { NEED(3); pt.r = data[pos]; pt.g = data[pos + 1]; pt.b = data[pos + 2]; pos += 3; }
        if (tag & 0x02) { NEED(3); pt.c4 = data[pos]; pt.c5 = data[pos + 1]; pt.c6 = data[pos + 2]; pos += 3; }
        if (tag & 0x04) { NEED(2); pt.x = rd16(data + pos); pos += 2; }
        if (tag & 0x08) { NEED(2); pt.y = rd16(data + pos); pos += 2; }
        if (tag & 0x40) {
            NEED(1);
            if (data[pos++] == 0) { NEED(2); pos += 2; }
        }
        local.points++;
        if (sink && sink->point && !sink->point(sink->ctx, &pt)) {
            return FB4_ERR_SINK;
        }
    }
#undef NEED
    return FB4_ERR_NO_END;
}

/* ---- Session ---------------------------------------------------------- */

/* 2026-01-01T00:00:00Z: the board clock's power-on value. */
#define FB4_CLOCK_BASE_UNIX 1767225600LL

static int64_t days_from_civil(int64_t y, unsigned m, unsigned d)
{
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static void civil_from_days(int64_t z, int *y, unsigned *m, unsigned *d)
{
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t yy = (int64_t)yoe + era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp < 10 ? mp + 3 : mp - 9;
    *y = (int)(yy + (*m <= 2));
}

static unsigned days_in_month(int y, unsigned m)
{
    static const uint8_t n[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    return m == 2 && leap ? 29u : n[m - 1];
}

static int64_t board_clock(const fb4_session_t *s, int64_t now_us)
{
    return FB4_CLOCK_BASE_UNIX + now_us / 1000000 + s->rtc_offset_s;
}

void fb4_session_init(fb4_session_t *s, const fb4_identity_t *id, int64_t now_us)
{
    memset(s, 0, sizeof(*s));
    s->identity = *id;
    s->report_id = 0xD1000000u;
    s->connected_us = now_us;
    s->last_receipt_us = -1;
}

static size_t reply_words(uint8_t *out, const fb4_header_t *h, const uint8_t *payload, size_t n,
                          uint32_t a, uint32_t b, uint32_t c, uint32_t d)
{
    size_t total = FB4_HEADER_BYTES + n;
    fb4_header_write(out, (uint16_t)(0x8000u | h->cmd), 0, (uint32_t)total, h->id,
                     (uint64_t)a | ((uint64_t)b << 32), (uint64_t)c | ((uint64_t)d << 32));
    if (n) {
        memcpy(out + FB4_HEADER_BYTES, payload, n);
    }
    return total;
}

static bool aci_writable(uint32_t prop)
{
    /* The traced 15-property projector correction batch. */
    return (prop >= 0xf1bc && prop <= 0xf1c8) || prop == 0xf1ca || prop == 0xf1cb;
}

static size_t aci_reply(fb4_session_t *s, const fb4_header_t *h, uint8_t *out, size_t out_cap)
{
    const fb4_identity_t *id = &s->identity;
    uint32_t fixed[5][2] = {
        { 0xf011, id->serial },
        { 0xf012, (uint32_t)id->fw_major * 256u + id->fw_minor },
        { 0xf013, id->fw_build },
        { 0xf031, 3300 },
        { 0xf119, id->max_scan_rate },
    };
    size_t n = (size_t)(5 + s->aci_count) * 8u;
    if (FB4_HEADER_BYTES + n > out_cap) {
        return 0;
    }
    uint8_t *p = out + FB4_HEADER_BYTES;
    for (int i = 0; i < 5; i++, p += 8) {
        wr32(p, fixed[i][0]);
        wr32(p + 4, fixed[i][1]);
    }
    for (int i = 0; i < s->aci_count; i++, p += 8) {
        wr32(p, s->aci[i].prop);
        wr32(p + 4, s->aci[i].value);
    }
    fb4_header_write(out, 0x8031, 0, (uint32_t)(FB4_HEADER_BYTES + n), h->id, 0, 0);
    return FB4_HEADER_BYTES + n;
}

fb4_event_t fb4_session_handle(fb4_session_t *s, const uint8_t *msg, size_t len,
                               const uint8_t *table, int64_t now_us,
                               uint8_t *out, size_t out_cap, size_t *out_len)
{
    *out_len = 0;
    if (len < FB4_HEADER_BYTES) {
        return FB4_EVENT_NONE;
    }
    fb4_header_t h;
    fb4_header_read(msg, &h);
    size_t body = len - FB4_HEADER_BYTES;
    uint32_t p0 = (uint32_t)h.time, p1 = (uint32_t)(h.time >> 32);
    uint32_t p2 = (uint32_t)h.exp, p3 = (uint32_t)(h.exp >> 32);

    if (h.cmd == FB4_CMD_DISPLAY) {
        return s->hello ? FB4_EVENT_DISPLAY : FB4_EVENT_NONE;
    }
    if (h.flags) {
        s->unanswered++;
        return FB4_EVENT_NONE;
    }

    if (h.cmd == FB4_CMD_HELLO) {
        if (body != FB4_HELLO_BODY_BYTES || memcmp(msg + FB4_HEADER_BYTES, "DNYB", 4) != 0 ||
            out_cap < FB4_HELLO_REPLY_BYTES) {
            s->unanswered++;
            return FB4_EVENT_NONE;
        }
        int64_t rtc = s->rtc_offset_s;
        fb4_identity_t id = s->identity;
        fb4_session_init(s, &id, now_us);
        s->rtc_offset_s = rtc;
        s->hello = true;
        s->token = rd32(msg + FB4_HEADER_BYTES + 12);
        *out_len = build_identity_reply(out, &s->identity, h.id);
        if (table) {
            /* The response dword at identity +48 is the zero written above. */
            fb4_session_key(table, s->token, 0, s->key);
            s->key_valid = true;
        }
        return FB4_EVENT_HELLO;
    }
    if (h.cmd == FB4_CMD_KEEPALIVE) {
        if (body == 0) {
            fb4_header_write(out, 0x8000, 0, FB4_HEADER_BYTES, h.id, 0, 0);
            *out_len = FB4_HEADER_BYTES;
        }
        return FB4_EVENT_NONE;
    }
    if (!s->hello) {
        s->unanswered++;
        return FB4_EVENT_NONE;
    }
    if (out_cap < FB4_MAX_REPLY_BYTES) {
        return FB4_EVENT_NONE;
    }

    switch (h.cmd) {
    case FB4_CMD_OUTPUT_ON:
    case FB4_CMD_OUTPUT_OFF:
        if (body) {
            break;
        }
        s->output_enabled = h.cmd == FB4_CMD_OUTPUT_ON;
        return s->output_enabled ? FB4_EVENT_OUTPUT_ON : FB4_EVENT_OUTPUT_OFF;

    case 0x0031:  /* ACI query */
        if (!body) {
            *out_len = aci_reply(s, &h, out, out_cap);
            return FB4_EVENT_NONE;
        }
        break;

    case 0x0030:  /* ACI write */
        if (body) {
            break;
        }
        if (!aci_writable(p0)) {
            *out_len = reply_words(out, &h, NULL, 0, 8, 0, 0, 0);
            return FB4_EVENT_NONE;
        }
        for (int i = 0; i < s->aci_count; i++) {
            if (s->aci[i].prop == p0) {
                s->aci[i].value = p1;
                *out_len = reply_words(out, &h, NULL, 0, 0, 0, 0, 0);
                return FB4_EVENT_NONE;
            }
        }
        if (s->aci_count < FB4_MAX_ACI_WRITES) {
            s->aci[s->aci_count].prop = p0;
            s->aci[s->aci_count].value = p1;
            s->aci_count++;
        }
        *out_len = reply_words(out, &h, NULL, 0, 0, 0, 0, 0);
        return FB4_EVENT_NONE;

    case 0x0A03:  /* RTC date */
    case 0x0A04: {  /* RTC time */
        if (body) {
            break;
        }
        int64_t t = board_clock(s, now_us);
        int64_t days = t >= 0 ? t / 86400 : -((-t + 86399) / 86400);
        int64_t secs = t - days * 86400;
        if (h.cmd == 0x0A03) {
            int y; unsigned m, d;
            civil_from_days(days, &y, &m, &d);
            *out_len = reply_words(out, &h, NULL, 0, (uint32_t)y, m, d, 0);
        } else {
            *out_len = reply_words(out, &h, NULL, 0, (uint32_t)(secs / 3600),
                                   (uint32_t)(secs / 60 % 60), (uint32_t)(secs % 60), 0);
        }
        return FB4_EVENT_NONE;
    }

    case 0x0A05:  /* set RTC date: the host marks writes complete itself */
    case 0x0A06: {
        if (body) {
            break;
        }
        int64_t t = board_clock(s, now_us);
        int64_t days = t >= 0 ? t / 86400 : -((-t + 86399) / 86400);
        int64_t secs = t - days * 86400;
        int64_t next;
        if (h.cmd == 0x0A05) {
            if (p0 < 1980 || p0 > 2099 || p1 < 1 || p1 > 12 || p2 < 1 || p2 > days_in_month((int)p0, p1)) {
                return FB4_EVENT_NONE;
            }
            next = days_from_civil(p0, p1, p2) * 86400 + secs;
        } else {
            if (p0 > 23 || p1 > 59 || p2 > 59) {
                return FB4_EVENT_NONE;
            }
            next = days * 86400 + (int64_t)p0 * 3600 + p1 * 60 + p2;
        }
        s->rtc_offset_s += next - t;
        return FB4_EVENT_NONE;
    }

    case 0x0A0E:  /* clock owner read */
    case 0x0A0F:  /* clock owner write: P0/P1 TDateTime, P2/P3 roll code and system ID */
        if (body) {
            break;
        }
        if (h.cmd == 0x0A0F) {
            s->clock_stamp = h.time;
            s->clock_owner = h.exp;
        }
        fb4_header_write(out, (uint16_t)(0x8000u | h.cmd), 0, FB4_HEADER_BYTES, h.id,
                         s->clock_stamp, s->clock_owner);
        *out_len = FB4_HEADER_BYTES;
        return FB4_EVENT_NONE;

    case 0x0D01:  /* peripheral slot query: report every slot absent */
        if (!body && p0 == 10 && p3 < 8) {
            *out_len = reply_words(out, &h, NULL, 0, 10, 1, 0, p3);
            return FB4_EVENT_NONE;
        }
        break;

    case 0x1201:  /* projector geometry upload */
        if (body == 16900) {
            *out_len = reply_words(out, &h, NULL, 0, 0, 0, 0, 0);
            return FB4_EVENT_NONE;
        }
        break;

    default:
        break;
    }
    /* Includes 0A07 (OTP) and 0A08 (CPU ID): BEYOND times these out and continues. */
    (void)p2;
    s->unanswered++;
    return FB4_EVENT_NONE;
}

size_t fb4_session_receipt(fb4_session_t *s, const fb4_header_t *frame, int64_t now_us,
                           uint8_t out[FB4_RECEIPT_BYTES])
{
    if (s->last_receipt_us >= 0 && now_us - s->last_receipt_us < 250000) {
        return 0;
    }
    s->last_receipt_us = now_us;

    uint64_t ns = (uint64_t)(now_us - s->connected_us) * 1000u;
    uint32_t hi = (uint32_t)(ns / 1000000000u);
    uint32_t frac = (uint32_t)(((ns % 1000000000u) << 31) / 1000000000u);
    /* A 48-byte record stores high then low; header words are in the opposite order. */
    uint32_t ref_hi = frame->time ? (uint32_t)(frame->time >> 32) : hi;
    uint32_t ref_lo = frame->time ? (uint32_t)frame->time : frac;
    uint32_t words[12] = { frame->id, hi, frac, ref_hi, ref_lo, hi, frac, hi, frac, hi, frac, 0 };

    s->report_id++;
    if (s->report_id == frame->id) {
        s->report_id++;
    }
    fb4_header_write(out, FB4_CMD_RECEIPT, 0, FB4_RECEIPT_BYTES, s->report_id, 0, 0);
    for (int i = 0; i < 12; i++) {
        wr32(out + FB4_HEADER_BYTES + 4 * i, words[i]);
    }
    return FB4_RECEIPT_BYTES;
}
