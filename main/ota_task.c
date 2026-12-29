#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include "esp_timer.h"
#include "esp_system.h"
#include "esp_cpu.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "mlkem_native.h"
#include "mldsa_native.h"
#include "crypto_verify.h"
#include "mbedtls/gcm.h"
#include "mbedtls/sha256.h"
#include "wifi_init.h"
#include "ota_http_download.h"
#include "pqc_keys.h"
#include "ota_task.h"
#include "secrets.h"
#include "suite.h"

static const char *TAG = "ota_task";

#define FIRMWARE_URL SERVER_BASE FIRMWARE_PATH

// Chunk size for streaming decrypt + flash write. RAM usage stays flat at
// roughly 2x this value regardless of firmware size.
#define OTA_CHUNK_SIZE 4096
#define OTA_TASK_STACK 65536

// Constant-time buffer compare, so a tag mismatch doesn't leak timing info
// about how many leading bytes matched.
static int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++)
    {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff; // 0 => equal
}

static void ota_download_and_apply_task(void *pvParameters)
{
    if (wifi_init_sta(WIFI_SSID, WIFI_PASSWORD) != ESP_OK)
    {
        ESP_LOGE(TAG, "Wi-Fi connect failed - OTA skipped, device stays up");
        vTaskDelete(NULL);
        return;
    }
    size_t heap_after_wifi = esp_get_free_heap_size();

    int64_t t_start = esp_timer_get_time();
    int64_t t0, t_kem_us = 0, t_hkdf_us = 0, t_stream_us = 0,
                t_tag_us = 0, t_sig_us = 0, t_finish_us = 0;
    uint64_t crypto_cycles = 0;
    const char *kem_status = "NOT RUN", *tag_status = "NOT RUN", *sig_status = "NOT RUN";

    ota_bundle_stream_t stream;
    esp_err_t err = ota_download_bundle_header(FIRMWARE_URL, &stream);
    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Bundle header download failed: %s", esp_err_to_name(err));
        vTaskDelete(NULL);
        return;
    }
    int64_t t_header_us = esp_timer_get_time() - t_start;

    // --- Key exchange step (ML-KEM decapsulation, or ECDH in the classical suite) ---
    uint8_t shared_secret[32];
    t0 = esp_timer_get_time();
    int kem_ret = suite_kem_decap(stream.ct_kem, shared_secret);
    t_kem_us = esp_timer_get_time() - t0;
    if (kem_ret != 0)
    {
        ESP_LOGE(TAG, "FAILURE: key exchange step failed (%d)", kem_ret);
        ota_bundle_stream_close(&stream);
        vTaskDelete(NULL);
        return;
    }
    kem_status = "OK";
    ESP_LOGI(TAG, "Key exchange OK (%lld us)", (long long)t_kem_us);

    // --- HKDF -> AES key and GCM IV ---
    uint8_t aes_key[CRYPTO_VERIFY_KEY_BYTES];

    static const uint8_t hkdf_info[] =
        "esp32-pq-ota-aes-key-v1";

    static const uint8_t hkdf_info_iv[] =
        "esp32-pq-ota-gcm-iv-v1";

    uint8_t iv_full[CRYPTO_VERIFY_KEY_BYTES];

    t0 = esp_timer_get_time();

    int hkdf_key_ret = crypto_verify_derive_aes_key(
        shared_secret,
        sizeof(shared_secret),
        hkdf_info,
        sizeof(hkdf_info) - 1,
        aes_key);

    int hkdf_iv_ret = -1;

    if (hkdf_key_ret == 0)
    {
        hkdf_iv_ret = crypto_verify_derive_aes_key(
            shared_secret,
            sizeof(shared_secret),
            hkdf_info_iv,
            sizeof(hkdf_info_iv) - 1,
            iv_full);
    }

    t_hkdf_us = esp_timer_get_time() - t0;

    memset(shared_secret, 0, sizeof(shared_secret));

    if (hkdf_key_ret != 0 || hkdf_iv_ret != 0)
    {
        ESP_LOGE(TAG,
                 "HKDF failed: key_ret=%d, iv_ret=%d",
                 hkdf_key_ret, hkdf_iv_ret);

        memset(aes_key, 0, sizeof(aes_key));
        memset(iv_full, 0, sizeof(iv_full));

        ota_bundle_stream_close(&stream);
        vTaskDelete(NULL);
        return;
    }

    uint8_t iv[CRYPTO_VERIFY_IV_BYTES];

    memcpy(iv, iv_full, sizeof(iv));

    memset(iv_full, 0, sizeof(iv_full));
    // --- Initialize OTA, AES-GCM and SHA-256 contexts ---

    // Select the inactive OTA partition.
    const esp_partition_t *update_partition =
        esp_ota_get_next_update_partition(NULL);

    if (update_partition == NULL)
    {
        ESP_LOGE(TAG, "No available OTA update partition");
        memset(aes_key, 0, sizeof(aes_key));
        ota_bundle_stream_close(&stream);
        vTaskDelete(NULL);
        return;
    }

    // OTA handle and state.
    esp_ota_handle_t ota_handle = 0;
    bool ota_started = false;

    // Initialize cryptographic contexts.
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);

    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);

    // Configure AES-GCM.
    int gcm_ret = mbedtls_gcm_setkey(
        &gcm,
        MBEDTLS_CIPHER_ID_AES,
        aes_key,
        CRYPTO_VERIFY_KEY_BYTES * 8);

    if (gcm_ret == 0)
    {
        gcm_ret = mbedtls_gcm_starts(
            &gcm,
            MBEDTLS_GCM_DECRYPT,
            iv,
            sizeof(iv));
    }

    // Initialize SHA-256.
    int sha_ret = mbedtls_sha256_starts(&sha, 0);

    memset(aes_key, 0, sizeof(aes_key));

    if (gcm_ret != 0 || sha_ret != 0)
    {
        ESP_LOGE(TAG,
                 "Crypto initialization failed: GCM=%d SHA=%d",
                 gcm_ret, sha_ret);

        mbedtls_gcm_free(&gcm);
        mbedtls_sha256_free(&sha);
        ota_bundle_stream_close(&stream);
        vTaskDelete(NULL);
        return;
    }

    // Begin OTA operation.
    esp_err_t ota_err = esp_ota_begin(
        update_partition,
        stream.ciphertext_len,
        &ota_handle);

    if (ota_err != ESP_OK)
    {
        ESP_LOGE(TAG, "esp_ota_begin failed: %s",
                 esp_err_to_name(ota_err));

        mbedtls_gcm_free(&gcm);
        mbedtls_sha256_free(&sha);
        ota_bundle_stream_close(&stream);
        vTaskDelete(NULL);
        return;
    }

    ota_started = true;
    // --- Stream: download + AES-GCM decrypt + SHA-256 + flash write ---
    {
        static uint8_t in_buf[OTA_CHUNK_SIZE];
        static uint8_t out_buf[OTA_CHUNK_SIZE];
        size_t remaining = stream.ciphertext_len;

        t0 = esp_timer_get_time();
        while (remaining > 0)
        {
            size_t chunk = remaining < OTA_CHUNK_SIZE ? remaining : OTA_CHUNK_SIZE;

            if (ota_http_read_exact(stream.client, in_buf, chunk) != ESP_OK)
            {
                ESP_LOGE(TAG, "Ciphertext stream read failed");
                goto cleanup_fail;
            }
            size_t out_len = 0;

            uint32_t c0 = esp_cpu_get_cycle_count();
            if (mbedtls_gcm_update(&gcm, in_buf, chunk, out_buf, sizeof(out_buf), &out_len) != 0)
            {
                ESP_LOGE(TAG, "AES-GCM update failed");
                goto cleanup_fail;
            }
            mbedtls_sha256_update(&sha, out_buf, out_len);
            crypto_cycles += (uint32_t)(esp_cpu_get_cycle_count() - c0);

            if (esp_ota_write(ota_handle, out_buf, out_len) != ESP_OK)
            {
                ESP_LOGE(TAG, "esp_ota_write failed");
                goto cleanup_fail;
            }
            remaining -= chunk;
        }
        t_stream_us = esp_timer_get_time() - t0;
        ESP_LOGI(TAG, "Streamed and wrote %zu decrypted bytes", stream.ciphertext_len);
    }

    // --- AES-GCM tag check ---
    {
        uint8_t computed_tag[CRYPTO_VERIFY_TAG_BYTES];
        size_t final_len = 0;
        t0 = esp_timer_get_time();
        mbedtls_gcm_finish(&gcm, NULL, 0, &final_len, computed_tag, sizeof(computed_tag));
        int diff = ct_memcmp(computed_tag, stream.tag, sizeof(computed_tag));
        t_tag_us = esp_timer_get_time() - t0;
        if (diff != 0)
        {
            tag_status = "FAILED";
            ESP_LOGE(TAG, "FAILURE: AES-GCM auth tag mismatch - refusing to boot this image");
            goto cleanup_fail;
        }
        tag_status = "OK";
        ESP_LOGI(TAG, "AES-GCM tag verified");
    }

    // --- Signature check (ML-DSA-44, or ECDSA in the classical suite) ---
    {
        uint8_t hash[32];
        mbedtls_sha256_finish(&sha, hash);

        t0 = esp_timer_get_time();
        int vr = suite_verify(hash, stream.sig);
        t_sig_us = esp_timer_get_time() - t0;
        if (vr != 0)
        {
            sig_status = "FAILED";
            ESP_LOGE(TAG, "FAILURE: signature verification failed - refusing to flash");
            goto cleanup_fail;
        }
        sig_status = "OK";
        ESP_LOGI(TAG, "Signature verified");
    }

    // --- Finalize image and switch boot partition ---
    t0 = esp_timer_get_time();
    {
        esp_err_t e2 = esp_ota_end(ota_handle);
        if (e2 != ESP_OK)
        {
            ESP_LOGE(TAG, "esp_ota_end failed: %s", esp_err_to_name(e2));
            ota_started = false;
            goto cleanup_fail;
        }
    }
    if (esp_ota_set_boot_partition(update_partition) != ESP_OK)
    {
        ESP_LOGE(TAG, "esp_ota_set_boot_partition failed");
        goto cleanup_close;
    }
    t_finish_us = esp_timer_get_time() - t0;

    // --- Summary ---
    {
        size_t fw_bytes = stream.ciphertext_len;
        size_t overhead = KEM_PART_LEN + SIG_LEN + CRYPTO_VERIFY_TAG_BYTES + 4;
        size_t bundle_bytes = fw_bytes + overhead;
        int64_t total_us = esp_timer_get_time() - t_start;

        printf("\n================ OTA SUMMARY ================\n");
        printf("Suite         : %s\n", SUITE_NAME);
        printf("Firmware size : %u bytes\n", (unsigned)fw_bytes);
        printf("Bundle size   : %u bytes\n", (unsigned)bundle_bytes);
        printf("Overhead      : %u bytes (%d KEM part, %d signature, %d tag, 4 length)\n",
               (unsigned)overhead, (int)KEM_PART_LEN, (int)SIG_LEN,
               (int)CRYPTO_VERIFY_TAG_BYTES);
        printf("Key exchange step        : %s (%lld us)\n", kem_status, (long long)t_kem_us);
        printf("HKDF-SHA256 key+IV derive: OK (%lld us)\n", (long long)t_hkdf_us);
        printf("AES-GCM tag verified     : %s (%lld us final tag check)\n", tag_status, (long long)t_tag_us);
        printf("Signature                : %s (%lld us, %.2f ms)\n", sig_status,
               (long long)t_sig_us, t_sig_us / 1000.0);
        printf("Header download          : %.2f s\n", t_header_us / 1e6);
        printf("Download+decrypt+flash   : %.2f s\n", t_stream_us / 1e6);
        printf("Image validate + switch  : %.2f s\n", t_finish_us / 1e6);
        printf("Total OTA time           : %.2f s\n", total_us / 1e6);
        printf("Free heap now            : %u bytes\n", (unsigned)esp_get_free_heap_size());
        printf("Min free heap (peak use) : %u bytes\n", (unsigned)esp_get_minimum_free_heap_size());
        printf("Task stack high-water    : %u bytes free\n",
               (unsigned)uxTaskGetStackHighWaterMark(NULL));
        printf("=============================================\n\n");
        int heap_peak_ota = (int)heap_after_wifi - (int)esp_get_minimum_free_heap_size();
        if (heap_peak_ota < 0)
            heap_peak_ota = 0;
        printf("CSV,OTA,%s,fw=%u,total_ms=%lld,kem_us=%lld,hkdf_us=%lld,stream_ms=%lld,"
               "crypto_ms=%.1f,sig_us=%lld,min_heap=%u,stack_used=%u\n",
               SUITE_NAME, (unsigned)fw_bytes, (long long)(total_us / 1000),
               (long long)t_kem_us, (long long)t_hkdf_us, (long long)(t_stream_us / 1000),
               (double)crypto_cycles / (CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ * 1000.0),
               (long long)t_sig_us, (unsigned)esp_get_minimum_free_heap_size(),
               (unsigned)(OTA_TASK_STACK - uxTaskGetStackHighWaterMark(NULL)));
        fflush(stdout);
    }

    mbedtls_gcm_free(&gcm);
    mbedtls_sha256_free(&sha);
    ota_bundle_stream_close(&stream);

    ESP_LOGI(TAG, "OTA update applied - rebooting");
    vTaskDelay(pdMS_TO_TICKS(500));
    esp_restart();

cleanup_fail:
    if (ota_started)
    {
        esp_ota_abort(ota_handle);
    }
cleanup_close:
    mbedtls_gcm_free(&gcm);
    mbedtls_sha256_free(&sha);
    ota_bundle_stream_close(&stream);
    vTaskDelete(NULL);
}

void ota_task_start(void)
{
    BaseType_t result = xTaskCreate(ota_download_and_apply_task, "ota_download_apply",
                                    OTA_TASK_STACK, NULL, 5, NULL);
    if (result != pdPASS)
    {
        ESP_LOGE(TAG, "FAILED to create ota_download_apply_task");
    }
}