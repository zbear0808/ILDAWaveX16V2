#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#define FB4_PROTOCOL_TCP_PORT 3348
#define FB4_PROTOCOL_UDP_PORT 9022

/* 8.3 name: the SD card is mounted without long file names. */
#define FB4_KEY_TABLE_FILE "FB4KEY.BIN"

/**
 * @brief Start the FB4 (Pangolin FlashBack 4) receiver emulation for BEYOND 5.8.
 *
 *  - UDP 9022: answers BE0D discovery probes and sends a 1 Hz FB40/8000 identity
 *  - TCP 3348: HELLO/identity, keepalive, the init-stage replies BEYOND waits
 *    for, output on/off, and E02 display frames with periodic 8A0D receipts
 *  - Frames are DES-unwrapped with the session key, decoded and played to the
 *    RP2354; a frame repeats only when BEYOND marks it repeatable
 *
 * Display frames need the operator-supplied FB4 key table, read from
 * FB4_KEY_TABLE_FILE in the SD card root (16384 or 32768 bytes). Without it
 * the board still connects but shows nothing.
 *
 * Must be called after net_manager_start(), rp_manager_start() and sd_manager_start().
 */
esp_err_t fb4_protocol_start(void);

/** Blank and stop output until BEYOND enables it again. */
void fb4_protocol_stop(void);

typedef struct {
    bool running;
    bool key_table_loaded;
    bool connected;
    bool output_enabled;
    uint32_t serial;
    char host[16];
    uint32_t sessions;
    uint32_t frames;
    uint32_t frames_dropped;
    uint32_t frames_undecodable;
    uint32_t frames_oversize;
    uint32_t unanswered;
    uint32_t pps;
} fb4_status_t;

void fb4_protocol_get_status(fb4_status_t *status);
