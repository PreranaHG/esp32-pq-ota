#include "suite.h"

#if !CONFIG_OTA_SUITE_CLASSICAL

#include <stddef.h>

#include "mlkem_native.h"
#include "mldsa_native.h"
#include "pqc_keys.h"

int suite_keys_init(void)
{
    return pqc_keys_init();
}

int suite_kem_decap(const uint8_t *kem_part, uint8_t ss[32])
{
    const uint8_t *sk = pqc_get_kem_sk();

    if (kem_part == NULL || ss == NULL || sk == NULL)
    {
        return -1;
    }

    return PQCP_MLKEM_NATIVE_MLKEM512_dec(ss, kem_part, sk);
}

int suite_verify(const uint8_t *digest32, const uint8_t *sig)
{
    const uint8_t *pk = pqc_get_dsa_pk();

    if (digest32 == NULL || sig == NULL || pk == NULL)
    {
        return -1;
    }

    return mldsa44_verify(sig, digest32, 32, NULL, 0, pk);
}

#endif /* !CONFIG_OTA_SUITE_CLASSICAL */