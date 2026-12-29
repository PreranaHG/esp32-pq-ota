#include "suite.h"

#if CONFIG_OTA_SUITE_CLASSICAL

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "esp_err.h"
#include "esp_log.h"
#include "esp_random.h"

#include "nvs.h"
#include "nvs_flash.h"

#include "mbedtls/bignum.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"

#if CONFIG_CLS_PROVISION_KEYS
#include "bootloader_random.h"
#endif

#include "vendor_ecdsa_pk.h"

static const char *TAG = "classical_suite";

#define NVS_NS      "cls_keys"
#define NVS_KEY_SK  "sk"
#define NVS_KEY_PK  "pk"

#define SK_LEN      32
#define PK_LEN      65
#define SIG_HALF    32

#define KEYPAIR_LOAD_OK      0
#define KEYPAIR_LOAD_ABSENT  1
#define KEYPAIR_LOAD_ERROR  (-1)

_Static_assert(KEM_PART_LEN == PK_LEN, "KEM_PART_LEN must equal an uncompressed P-256 point");
_Static_assert(SIG_LEN == 2 * SIG_HALF, "SIG_LEN must equal raw r||s for P-256");

static uint8_t s_sk[SK_LEN];
static uint8_t s_pk[PK_LEN];
static bool s_ready = false;

/* Random-number callback for mbedTLS. */
static int rng_cb(void *ctx, unsigned char *buf, size_t len)
{
    (void)ctx;
    esp_fill_random(buf, len);
    return 0;
}

static void wipe_keys(void)
{
    memset(s_sk, 0, sizeof(s_sk));
    memset(s_pk, 0, sizeof(s_pk));
}

#if CONFIG_CLS_PROVISION_KEYS
/*
 * Provisioning only: generate a new P-256 keypair into s_sk / s_pk.
 * The bootloader RNG is enabled so esp_fill_random returns true random
 * bytes (valid here because Wi-Fi is not running yet).
 */
static int generate_keypair(void)
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    size_t olen = 0;
    int ret;

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);

    bootloader_random_enable();

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);

    if (ret == 0)
    {
        ret = mbedtls_ecp_gen_keypair(&grp, &d, &Q, rng_cb, NULL);
    }

    bootloader_random_disable();

    if (ret == 0)
    {
        ret = mbedtls_mpi_write_binary(&d, s_sk, SK_LEN);
    }

    if (ret == 0)
    {
        ret = mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                             &olen, s_pk, PK_LEN);
    }

    if (ret == 0 && olen != PK_LEN)
    {
        ret = -1;
    }

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);

    return ret;
}

/*
 * Provisioning only: store s_sk / s_pk in NVS namespace cls_keys.
 * On failure, removes both keys again so no partial keypair is left behind.
 */
static int save_keypair_to_nvs(void)
{
    nvs_handle_t h;

    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "NVS write open failed: %s", esp_err_to_name(err));
        return -1;
    }

    esp_err_t sk_err = nvs_set_blob(h, NVS_KEY_SK, s_sk, SK_LEN);
    esp_err_t pk_err = nvs_set_blob(h, NVS_KEY_PK, s_pk, PK_LEN);

    if (sk_err == ESP_OK && pk_err == ESP_OK)
    {
        err = nvs_commit(h);
    }
    else
    {
        err = ESP_FAIL;
    }

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Failed to store classical keypair (sk: %s, pk: %s)",
                 esp_err_to_name(sk_err), esp_err_to_name(pk_err));
        nvs_erase_key(h, NVS_KEY_SK);
        nvs_erase_key(h, NVS_KEY_PK);
        nvs_commit(h);
        nvs_close(h);
        return -1;
    }

    nvs_close(h);
    return 0;
}
#endif /* CONFIG_CLS_PROVISION_KEYS */

/*
 * Check that the stored private scalar and public point belong together.
 * Returns 0 when the keypair is valid and consistent.
 */
static int validate_keypair(void)
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point stored_Q;
    mbedtls_ecp_point derived_Q;
    int ret;

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&stored_Q);
    mbedtls_ecp_point_init(&derived_Q);

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);

    if (ret == 0)
    {
        ret = mbedtls_mpi_read_binary(&d, s_sk, SK_LEN);
    }

    if (ret == 0)
    {
        ret = mbedtls_ecp_check_privkey(&grp, &d);
    }

    if (ret == 0)
    {
        ret = mbedtls_ecp_point_read_binary(&grp, &stored_Q, s_pk, PK_LEN);
    }

    if (ret == 0)
    {
        ret = mbedtls_ecp_check_pubkey(&grp, &stored_Q);
    }

    /* Derive the public point from the private scalar and compare. */
    if (ret == 0)
    {
        ret = mbedtls_ecp_mul(&grp, &derived_Q, &d, &grp.G, rng_cb, NULL);
    }

    if (ret == 0)
    {
        ret = mbedtls_ecp_point_cmp(&stored_Q, &derived_Q);
    }

    mbedtls_ecp_point_free(&derived_Q);
    mbedtls_ecp_point_free(&stored_Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);

    return ret;
}

/*
 * Read-only load of the existing keypair from NVS.
 *
 * Returns:
 *   KEYPAIR_LOAD_OK      both keys loaded
 *   KEYPAIR_LOAD_ABSENT  namespace missing, or both keys missing
 *   KEYPAIR_LOAD_ERROR   partial, wrong-length, or unreadable keypair
 */
static int load_keypair_from_nvs(void)
{
    nvs_handle_t h;

    esp_err_t err = nvs_open(NVS_NS, NVS_READONLY, &h);

    if (err == ESP_ERR_NVS_NOT_FOUND)
    {
        ESP_LOGW(TAG, "Namespace %s not found", NVS_NS);
        return KEYPAIR_LOAD_ABSENT;
    }

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "NVS open failed: %s", esp_err_to_name(err));
        return KEYPAIR_LOAD_ERROR;
    }

    size_t sk_len = 0;
    size_t pk_len = 0;

    esp_err_t sk_err = nvs_get_blob(h, NVS_KEY_SK, NULL, &sk_len);
    esp_err_t pk_err = nvs_get_blob(h, NVS_KEY_PK, NULL, &pk_len);

    if (sk_err == ESP_ERR_NVS_NOT_FOUND && pk_err == ESP_ERR_NVS_NOT_FOUND)
    {
        nvs_close(h);
        ESP_LOGW(TAG, "Both classical keys are absent");
        return KEYPAIR_LOAD_ABSENT;
    }

    if (sk_err != ESP_OK || pk_err != ESP_OK)
    {
        ESP_LOGE(TAG,
                 "Incomplete or unreadable classical keypair (sk: %s, pk: %s)",
                 esp_err_to_name(sk_err), esp_err_to_name(pk_err));
        nvs_close(h);
        return KEYPAIR_LOAD_ERROR;
    }

    if (sk_len != SK_LEN || pk_len != PK_LEN)
    {
        ESP_LOGE(TAG,
                 "Invalid key lengths (sk: %u, expected %u; pk: %u, expected %u)",
                 (unsigned)sk_len, (unsigned)SK_LEN,
                 (unsigned)pk_len, (unsigned)PK_LEN);
        nvs_close(h);
        return KEYPAIR_LOAD_ERROR;
    }

    sk_err = nvs_get_blob(h, NVS_KEY_SK, s_sk, &sk_len);
    pk_err = nvs_get_blob(h, NVS_KEY_PK, s_pk, &pk_len);

    nvs_close(h);

    if (sk_err != ESP_OK || pk_err != ESP_OK ||
        sk_len != SK_LEN || pk_len != PK_LEN)
    {
        ESP_LOGE(TAG, "Failed to read the complete classical keypair");
        return KEYPAIR_LOAD_ERROR;
    }

    return KEYPAIR_LOAD_OK;
}

/*
 * Loads and validates the device keypair.
 *
 * Normal builds never generate keys and never write NVS. With
 * CONFIG_CLS_PROVISION_KEYS, a keypair is generated and stored only when
 * BOTH keys are absent. A partial or invalid keypair is never overwritten.
 *
 * Returns 0 on success, -1 on any failure.
 */
int suite_keys_init(void)
{
    if (s_ready)
    {
        ESP_LOGI(TAG, "Classical keypair already initialized");
        return 0;
    }

    esp_err_t err = nvs_flash_init();

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "NVS init failed: %s (NVS is not erased automatically)",
                 esp_err_to_name(err));
        return -1;
    }

    int load_result = load_keypair_from_nvs();

    if (load_result == KEYPAIR_LOAD_ABSENT)
    {
#if CONFIG_CLS_PROVISION_KEYS
        ESP_LOGW(TAG, "PROVISIONING MODE: generating a new P-256 keypair");

        if (generate_keypair() != 0 || save_keypair_to_nvs() != 0)
        {
            ESP_LOGE(TAG, "Provisioning failed");
            wipe_keys();
            return -1;
        }

        ESP_LOGI(TAG, "New P-256 keypair generated and stored in NVS");
#else
        ESP_LOGE(TAG, "No P-256 keypair found and automatic generation is disabled");
        wipe_keys();
        return -1;
#endif
    }
    else if (load_result != KEYPAIR_LOAD_OK)
    {
        ESP_LOGE(TAG, "Stored P-256 keypair is incomplete or invalid; NVS preserved");
        wipe_keys();
        return -1;
    }
    else
    {
        ESP_LOGI(TAG, "Existing P-256 keypair loaded from NVS");
    }

    if (validate_keypair() != 0)
    {
        ESP_LOGE(TAG, "P-256 keypair failed validation; NVS preserved");
        wipe_keys();
        return -1;
    }

    s_ready = true;

    /* Print only the public key, never the private scalar. */
    printf("DEVICE_KEM_PK_HEX=");
    for (size_t i = 0; i < PK_LEN; i++)
    {
        printf("%02x", s_pk[i]);
    }
    printf("\n");

    ESP_LOGI(TAG, "Classical security suite initialized successfully");

    return 0;
}

/*
 * ECDH: shared secret from the sender's ephemeral public key (kem_part)
 * and the device's static private key.
 */
int suite_kem_decap(const uint8_t *kem_part, uint8_t ss[32])
{
    if (kem_part == NULL || ss == NULL || !s_ready)
    {
        return -1;
    }

    memset(ss, 0, 32);

    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    mbedtls_mpi d;
    mbedtls_mpi z;
    int ret;

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);

    if (ret == 0)
    {
        ret = mbedtls_ecp_point_read_binary(&grp, &Q, kem_part, KEM_PART_LEN);
    }

    /* The point comes from the network, so check it is on the curve. */
    if (ret == 0)
    {
        ret = mbedtls_ecp_check_pubkey(&grp, &Q);
    }

    if (ret == 0)
    {
        ret = mbedtls_mpi_read_binary(&d, s_sk, SK_LEN);
    }

    if (ret == 0)
    {
        ret = mbedtls_ecdh_compute_shared(&grp, &z, &Q, &d, rng_cb, NULL);
    }

    if (ret == 0)
    {
        ret = mbedtls_mpi_write_binary(&z, ss, 32);
    }

    if (ret != 0)
    {
        memset(ss, 0, 32);
    }

    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_group_free(&grp);

    return ret;
}

/*
 * ECDSA P-256 verification over a 32-byte SHA-256 digest.
 * sig is raw r||s (32 bytes each).
 */
int suite_verify(const uint8_t *digest32, const uint8_t *sig)
{
    if (digest32 == NULL || sig == NULL)
    {
        return -1;
    }

    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    mbedtls_mpi r;
    mbedtls_mpi s;
    int ret;

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);

    if (ret == 0)
    {
        ret = mbedtls_ecp_point_read_binary(&grp, &Q, VENDOR_ECDSA_PK, PK_LEN);
    }

    if (ret == 0)
    {
        ret = mbedtls_ecp_check_pubkey(&grp, &Q);
    }

    if (ret == 0)
    {
        ret = mbedtls_mpi_read_binary(&r, sig, SIG_HALF);
    }

    if (ret == 0)
    {
        ret = mbedtls_mpi_read_binary(&s, sig + SIG_HALF, SIG_HALF);
    }

    if (ret == 0)
    {
        ret = mbedtls_ecdsa_verify(&grp, digest32, 32, &Q, &r, &s);
    }

    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_group_free(&grp);

    return ret;
}

#endif /* CONFIG_OTA_SUITE_CLASSICAL */