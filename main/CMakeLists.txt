idf_component_register(
    SRCS "pqc_ota_main.c" "aes_gcm_demo.c" "pqc_keys.c"
         "pq_suite.c" "classical_suite.c"
         "ota_task.c" "wifi_init.c" "ota_http_download.c"
    INCLUDE_DIRS "."
    REQUIRES mlkem512 mldsa44 crypto_verify esp_http_client esp_wifi
             esp_netif esp_event nvs_flash app_update esp_timer esp_hw_support
    PRIV_REQUIRES mbedtls bootloader_support)