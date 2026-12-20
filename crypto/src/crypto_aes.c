#include <crypto/symmetric.h>
#include "crypto_internal.h"
#include <gmssl/aes.h>
#include <stdlib.h>
#include <string.h>

struct salts_crypto_aes_ctr_ctx {
  AES_KEY key;
  uint8_t counter[16], tail[16];
  size_t available;
  int exhausted;
};

/* Check the last block requested, so the all-ones block is usable once. */
static int ctr_fits(const uint8_t counter[16], size_t size) {
  if (!size) return 1;
  uint64_t carry = (size - 1) / 16;
  for (int i = 15; i >= 0; --i) carry = (carry + counter[i]) >> 8;
  return carry == 0;
}

void salts_crypto_aes_ctr_destroy(salts_crypto_aes_ctr_ctx *ctx) {
  if (ctx) { salts_crypto_clear(ctx, sizeof(*ctx)); free(ctx); }
}

int salts_crypto_aes_ctr_create(const uint8_t *key, size_t key_size,
    const uint8_t iv[16], salts_crypto_aes_ctr_ctx **output) {
  if (!output || (key && salts_crypto_overlap(output, sizeof(*output), key, key_size)) ||
      (iv && salts_crypto_overlap(output, sizeof(*output), iv, 16))) return SALTS_CRYPTO_EINVAL;
  *output = NULL;
  if (!iv || !key || (key_size != 16 && key_size != 24 && key_size != 32))
    return SALTS_CRYPTO_EINVAL;
  salts_crypto_aes_ctr_ctx *ctx = calloc(1, sizeof(*ctx));
  if (!ctx) return SALTS_CRYPTO_ENOMEM;
  if (aes_set_encrypt_key(&ctx->key, key, key_size) != 1) {
    salts_crypto_aes_ctr_destroy(ctx);
    return SALTS_CRYPTO_ECRYPTO;
  }
  memcpy(ctx->counter, iv, sizeof(ctx->counter));
  *output = ctx;
  return SALTS_CRYPTO_OK;
}

int salts_crypto_aes_ctr_reset(salts_crypto_aes_ctr_ctx *ctx, const uint8_t iv[16]) {
  if (!ctx || !iv || salts_crypto_overlap(iv, 16, ctx, sizeof(*ctx))) return SALTS_CRYPTO_EINVAL;
  memcpy(ctx->counter, iv, sizeof(ctx->counter));
  salts_crypto_clear(ctx->tail, sizeof(ctx->tail));
  ctx->available = 0;
  ctx->exhausted = 0;
  return SALTS_CRYPTO_OK;
}

int salts_crypto_aes_ctr_update(salts_crypto_aes_ctr_ctx *ctx,
    const uint8_t *input, size_t size, uint8_t *output, size_t capacity) {
  static const uint8_t zero[16] = {0};
  if (!ctx || (!input && size) || (!output && size) || capacity < size ||
      (input != output && salts_crypto_overlap(input, size, output, size)) ||
      salts_crypto_overlap(input, size, ctx, sizeof(*ctx)) ||
      salts_crypto_overlap(output, size, ctx, sizeof(*ctx))) return SALTS_CRYPTO_EINVAL;
  /* Admit the complete request before spending even a cached byte. */
  if (size > ctx->available &&
      (ctx->exhausted || !ctr_fits(ctx->counter, size - ctx->available)))
    return SALTS_CRYPTO_EINVAL;
  while (size && ctx->available) {
    *output++ = *input++ ^ ctx->tail[sizeof(ctx->tail) - ctx->available];
    --ctx->available;
    --size;
  }
  if (!size) return SALTS_CRYPTO_OK;
  size_t whole = size - size % sizeof(ctx->tail);
  if (whole) aes_ctr_encrypt(&ctx->key, ctx->counter, input, whole, output);
  if (whole != size) {
    aes_ctr_encrypt(&ctx->key, ctx->counter, zero, sizeof(zero), ctx->tail);
    for (size_t i = whole; i < size; ++i) output[i] = input[i] ^ ctx->tail[i - whole];
    ctx->available = sizeof(ctx->tail) - (size - whole);
  }
  /* The provider increments the counter once per block. A wrapped counter
   * can still have a valid tail, but must never generate another block. */
  ctx->exhausted = memcmp(ctx->counter, zero, sizeof(zero)) == 0;
  return SALTS_CRYPTO_OK;
}

int salts_crypto_aes_crypt(salts_crypto_aes_mode mode, int decrypt,
    const uint8_t *key, size_t key_size, const uint8_t iv[16],
    const uint8_t *input, size_t size, uint8_t *output, size_t capacity) {
  AES_KEY native;
  uint8_t counter[16];
  uint8_t block[16];
  int ret;
  if ((mode != SALTS_CRYPTO_AES_CBC && mode != SALTS_CRYPTO_AES_CTR) ||
      (decrypt != 0 && decrypt != 1) || !key || !iv ||
      (key_size != 16 && key_size != 24 && key_size != 32) ||
      (!input && size) || (!output && size) || capacity < size ||
      (mode == SALTS_CRYPTO_AES_CBC && size % 16) ||
      (input != output && salts_crypto_overlap(input, size, output, size)) ||
      salts_crypto_overlap(output, size, key, key_size) ||
      salts_crypto_overlap(output, size, iv, 16)) return SALTS_CRYPTO_EINVAL;
  if (!size) return SALTS_CRYPTO_OK;
  if (mode == SALTS_CRYPTO_AES_CTR && !ctr_fits(iv, size)) return SALTS_CRYPTO_EINVAL;
  ret = mode == SALTS_CRYPTO_AES_CBC && decrypt ?
    aes_set_decrypt_key(&native, key, key_size) : aes_set_encrypt_key(&native, key, key_size);
  if (ret == 1) {
    if (mode == SALTS_CRYPTO_AES_CTR) {
      memcpy(counter, iv, sizeof(counter));
      aes_ctr_encrypt(&native, counter, input, size, output);
    } else if (decrypt && input == output) {
      /* The provider's multi-block CBC decrypt borrows the previous input
       * block as its IV; preserve that block before an identical output write. */
      memcpy(counter, iv, sizeof(counter));
      for (size_t offset = 0; offset < size; offset += 16) {
        memcpy(block, input + offset, sizeof(block));
        aes_cbc_decrypt_blocks(&native, counter, input + offset, 1, output + offset);
        memcpy(counter, block, sizeof(counter));
      }
    } else if (decrypt) aes_cbc_decrypt_blocks(&native, iv, input, size / 16, output);
    else aes_cbc_encrypt_blocks(&native, iv, input, size / 16, output);
  } else salts_crypto_clear(output, size);
  salts_crypto_clear(counter, sizeof(counter));
  salts_crypto_clear(block, sizeof(block));
  salts_crypto_clear(&native, sizeof(native));
  return ret == 1 ? SALTS_CRYPTO_OK : SALTS_CRYPTO_ECRYPTO;
}
