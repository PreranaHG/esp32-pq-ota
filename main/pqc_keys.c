#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_err.h"
#include "nvs_flash.h"
#include "nvs.h"

#include "mlkem_native.h"
#include "mldsa_native.h"
#include "pqc_keys.h"
#include "vendor_dsa_pk.h"

static const char *TAG = "pqc_keys";

#define NVS_NAMESPACE "pqc"
#define NVS_KEY_KEM_PK "kem_pk"
#define NVS_KEY_KEM_SK "kem_sk"

#define KEM_PK_LEN MLKEM_PUBLICKEYBYTES(512)
#define KEM_SK_LEN MLKEM_SECRETKEYBYTES(512)

/* Return values from load_from_nvs(). */
#define KEYS_LOAD_OK 0
#define KEYS_LOAD_ABSENT 1
#define KEYS_LOAD_ERROR -1

static uint8_t *s_kem_pk = NULL;
static uint8_t *s_kem_sk = NULL;
static int s_initialized = 0;

static void free_key_buffers(void)
{
    free(s_kem_pk);
    free(s_kem_sk);

    s_kem_pk = NULL;
    s_kem_sk = NULL;
}

static void print_kem_pk_hex(void)
{
    /* Public key only. Never print the private key. */
    printf("DEVICE_KEM_PK_HEX=");

    for (size_t i = 0; i < KEM_PK_LEN; i++)
    {
        printf("%02x", s_kem_pk[i]);
    }

    printf("\n");
}

/*
 * Load the existing ML-KEM keypair from NVS.
 *
 * Returns:
 * KEYS_LOAD_OK      Both keys loaded successfully.
 * KEYS_LOAD_ABSENT  Both keys are genuinely absent.
 * KEYS_LOAD_ERROR   Partial, invalid, or failed loading.
 */
static int load_from_nvs(void)
{
    nvs_handle_t h;

    esp_err_t err = nvs_open(
        NVS_NAMESPACE,
        NVS_READONLY,
        &h);

    /*
     * A missing namespace means neither key has been stored.
     * Other errors must not be treated as missing keys.
     */
    if (err == ESP_ERR_NVS_NOT_FOUND)
    {
        ESP_LOGW(TAG, "NVS namespace not found; no stored keypair");
        return KEYS_LOAD_ABSENT;
    }

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Failed to open NVS namespace: %s",
                 esp_err_to_name(err));
        return KEYS_LOAD_ERROR;
    }

    size_t pk_len = 0;
    size_t sk_len = 0;

    /*
     * Query the stored blob lengths before reading the data.
     * This lets us distinguish absent keys from invalid lengths.
     */
    esp_err_t pk_err = nvs_get_blob(
        h, NVS_KEY_KEM_PK, NULL, &pk_len);

    esp_err_t sk_err = nvs_get_blob(
        h, NVS_KEY_KEM_SK, NULL, &sk_len);

    /*
     * Both keys must be absent before generation is permitted.
     */
    if (pk_err == ESP_ERR_NVS_NOT_FOUND &&
        sk_err == ESP_ERR_NVS_NOT_FOUND)
    {
        nvs_close(h);
        ESP_LOGW(TAG, "Both ML-KEM keys are absent");
        return KEYS_LOAD_ABSENT;
    }

    /*
     * One missing key, or an NVS read error, is a failure.
     * Do not generate a replacement keypair.
     */
    if (pk_err != ESP_OK || sk_err != ESP_OK)
    {
        nvs_close(h);

        ESP_LOGE(TAG,
                 "Incomplete or unreadable ML-KEM keypair "
                 "(PK status: %s, SK status: %s)",
                 esp_err_to_name(pk_err),
                 esp_err_to_name(sk_err));

        return KEYS_LOAD_ERROR;
    }

    /*
     * Both blobs must have their expected lengths.
     */
    if (pk_len != KEM_PK_LEN || sk_len != KEM_SK_LEN)
    {
        nvs_close(h);

        ESP_LOGE(TAG,
                 "Invalid stored key lengths "
                 "(PK: %u, expected: %u; SK: %u, expected: %u)",
                 (unsigned)pk_len,
                 (unsigned)KEM_PK_LEN,
                 (unsigned)sk_len,
                 (unsigned)KEM_SK_LEN);

        return KEYS_LOAD_ERROR;
    }

    /*
     * Read the existing key data.
     */
    size_t actual_pk_len = KEM_PK_LEN;
    size_t actual_sk_len = KEM_SK_LEN;

    pk_err = nvs_get_blob(
        h, NVS_KEY_KEM_PK, s_kem_pk, &actual_pk_len);

    sk_err = nvs_get_blob(
        h, NVS_KEY_KEM_SK, s_kem_sk, &actual_sk_len);

    nvs_close(h);

    if (pk_err != ESP_OK ||
        sk_err != ESP_OK ||
        actual_pk_len != KEM_PK_LEN ||
        actual_sk_len != KEM_SK_LEN)
    {
        ESP_LOGE(TAG, "Failed to read complete ML-KEM keypair");
        return KEYS_LOAD_ERROR;
    }

    return KEYS_LOAD_OK;
}

static int save_to_nvs(void)
{
    nvs_handle_t h;

    esp_err_t err = nvs_open(
        NVS_NAMESPACE,
        NVS_READWRITE,
        &h);

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Failed to open NVS for writing: %s",
                 esp_err_to_name(err));
        return -1;
    }

    esp_err_t pk_err = nvs_set_blob(
        h, NVS_KEY_KEM_PK, s_kem_pk, KEM_PK_LEN);

    esp_err_t sk_err = nvs_set_blob(
        h, NVS_KEY_KEM_SK, s_kem_sk, KEM_SK_LEN);

    if (pk_err != ESP_OK || sk_err != ESP_OK)
    {
        ESP_LOGE(TAG, "Failed to write ML-KEM key blobs");
        nvs_close(h);
        return -1;
    }

    err = nvs_commit(h);
    nvs_close(h);

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Failed to commit ML-KEM keys to NVS: %s",
                 esp_err_to_name(err));
        return -1;
    }

    return 0;
}

/*
 * Initialize the ML-KEM keypair.
 *
 * Returns 0 only when a complete keypair has been loaded
 * or a new pair has been generated and successfully saved.
 *
 * Returns -1 on any initialization failure.
 */
int pqc_keys_init(void)
{
    if (s_initialized)
    {
        ESP_LOGI(TAG, "ML-KEM keys are already initialized");
        return 0;
    }

    /*
     * Initialize NVS without automatically erasing it.
     */
    esp_err_t err = nvs_flash_init();

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG,
                 "NVS initialization failed: %s. "
                 "NVS will not be erased automatically.",
                 esp_err_to_name(err));
        return -1;
    }

    /*
     * Allocate key buffers.
     */
    s_kem_pk = malloc(KEM_PK_LEN);
    s_kem_sk = malloc(KEM_SK_LEN);

    if (s_kem_pk == NULL || s_kem_sk == NULL)
    {
        ESP_LOGE(TAG, "Heap allocation failed for ML-KEM keys");
        free_key_buffers();
        return -1;
    }

    /*
     * First attempt to load the existing keypair.
     */
    int load_result = load_from_nvs();

    if (load_result == KEYS_LOAD_OK)
    {
        ESP_LOGI(TAG, "Existing ML-KEM-512 keypair loaded from NVS");
    }
    else if (load_result == KEYS_LOAD_ABSENT)
    {
        ESP_LOGE(TAG,
                 "No stored ML-KEM keypair found. "
                 "Automatic key generation is disabled.");

        free_key_buffers();
        return -1;
    }
    else
    {
        /*
         * Partial or invalid stored keys must not be replaced.
         */
        ESP_LOGE(TAG,
                 "Stored ML-KEM keypair is incomplete or invalid. "
                 "Initialization stopped; existing NVS data preserved.");

        free_key_buffers();
        return -1;
    }

    /*
     * Warn if the vendor public key is still a placeholder.
     */
    int all_zero = 1;

    for (size_t i = 0; i < sizeof(VENDOR_DSA_PK); i++)
    {
        if (VENDOR_DSA_PK[i] != 0)
        {
            all_zero = 0;
            break;
        }
    }

    if (all_zero)
    {
        ESP_LOGW(TAG,
                 "vendor_dsa_pk.h is a placeholder. "
                 "Vendor signature verification will not work.");
    }

    print_kem_pk_hex();

    s_initialized = 1;

    return 0;
}

const uint8_t *pqc_get_kem_sk(void)
{
    return s_initialized ? s_kem_sk : NULL;
}

const uint8_t *pqc_get_kem_pk(void)
{
    return s_initialized ? s_kem_pk : NULL;
}

const uint8_t *pqc_get_dsa_pk(void)
{
    return VENDOR_DSA_PK;
}