#pragma once
#include <stddef.h>
#include <stdint.h>
void ag256_init (void);
void ag256_enc (uint8_t *ct, uint8_t mac[32], const uint8_t *pt, size_t len,
                const uint8_t *ad, size_t ad_len, const uint8_t nonce[32],
                const uint8_t key[32]);
int ag256_dec (uint8_t *pt, const uint8_t *ct, size_t len,
               const uint8_t mac[32], const uint8_t *ad, size_t ad_len,
               const uint8_t nonce[32], const uint8_t key[32]);
void ag256_enc4 (uint8_t *ct[4], uint8_t *mac[4], const uint8_t *pt[4],
                 size_t len, const uint8_t *ad[4], size_t ad_len,
                 const uint8_t *nonce[4], const uint8_t key[32]);
void ag256_dec4 (uint8_t *pt[4], const uint8_t *ct[4], size_t len,
                 const uint8_t *ad[4], size_t ad_len, const uint8_t *nonce[4],
                 const uint8_t key[32], uint8_t *calc[4]);
