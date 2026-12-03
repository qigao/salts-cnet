#include "crypto_internal.h"

#include <core/error_codes.h>
#include <core/platform.h>

int salts_crypto_random_bytes(void *buffer, size_t length) {
  return secure_random(buffer, length) == SALTS_OK ? 0 : -1;
}
