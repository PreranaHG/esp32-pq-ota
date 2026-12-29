
#include "esp_log.h"
#include "suite.h"
#include "ota_task.h"
#define PAYLOAD_BUILD 0
static const char *TAG = "pqc_ota_main";

void app_main(void)
{
    ESP_LOGI(TAG, "========================================");
    ESP_LOGI(TAG, "       SECURE OTA APPLICATION");
    ESP_LOGI(TAG, "========================================");

    ESP_LOGI(TAG, "Selected Security Suite: %s", SUITE_NAME);
    ESP_LOGI(TAG, "Initializing security suite...");

    /*
     * Do not start OTA unless security initialization succeeds.
     */
    int init_result = suite_keys_init();

    if (init_result != 0)
    {
        ESP_LOGE(TAG,
                 "Security suite initialization failed. "
                 "OTA will NOT start.");
        return;
    }

    ESP_LOGI(TAG, "Security suite initialized successfully");
#if PAYLOAD_BUILD
    ESP_LOGW(TAG, "*** RUNNING VERSION 2 (installed via OTA) ***");
#else
    ESP_LOGI(TAG, "Starting secure OTA update task...");
    ota_task_start();
#endif
}
