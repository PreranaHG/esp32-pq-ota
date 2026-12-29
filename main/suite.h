#pragma once

#include <stdint.h>
#include "sdkconfig.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Security suite configuration.
 *
 * KEM_PART_LEN and SIG_LEN must match the wire format produced by the
 * backend bundle builders (build_bundle.py / build_bundle_classical.py).
 */

#if CONFIG_OTA_SUITE_CLASSICAL

#define SUITE_NAME     "classical"
#define KEM_PART_LEN   65
#define SIG_LEN        64
#define FIRMWARE_PATH  "/firmware"

/* Text used in the OTA summary printout */
#define KEM_PART_NAME  "ephemeral public key"
#define KEX_LABEL      "ECDH P-256 key agreement"
#define SIG_LABEL      "ECDSA P-256 signature"

#else

#define SUITE_NAME     "pq"
#define KEM_PART_LEN   768
#define SIG_LEN        2420
#define FIRMWARE_PATH  "/firmware"

/* Text used in the OTA summary printout */
#define KEM_PART_NAME  "KEM ciphertext"
#define KEX_LABEL      "ML-KEM-512 decapsulation"
#define SIG_LABEL      "ML-DSA-44 signature"

#endif

/*
 * One-time key setup. Call from app_main() before starting the OTA task.
 *
 * pq:         initializes (loads or creates) the ML-KEM keypair via
 *             pqc_keys_init() and prints DEVICE_KEM_PK_HEX=<hex>.
 * classical:  loads the existing P-256 device keypair from NVS namespace
 *             "cls_keys" and checks that the stored public and private
 *             keys match. It never generates keys and never erases NVS,
 *             and returns non-zero if the keys are missing or inconsistent.
 *
 * Returns 0 on success.
 */
int suite_keys_init(void);

/*
 * Key-exchange step: recovers the 32-byte shared secret from the KEM part
 * of the bundle (ML-KEM ciphertext, or the sender's ephemeral P-256 public
 * key). Returns 0 on success.
 */
int suite_kem_decap(const uint8_t *kem_part, uint8_t ss[32]);

/*
 * Signature step: verifies a signature over a 32-byte SHA-256 digest.
 * Returns 0 when the signature is valid.
 */
int suite_verify(const uint8_t *digest32, const uint8_t *sig);

#ifdef __cplusplus
}
#endif