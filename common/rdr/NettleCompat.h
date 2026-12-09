/*
 * QuantaVNC - Post-Quantum Cryptography VNC Platform
 * Copyright (C) 2026 Dyber, Inc.
 *
 * This is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

//
// Compatibility wrappers for the Nettle 3.x and 4.x digest APIs.
//
// Nettle 4.0 removed the length argument from the *_digest functions
// and the EAX_DIGEST macro; they now always produce the full-size
// digest. These wrappers keep the Nettle 3.x calling convention
// (explicit output length, which may truncate) and work with both.
//

#ifndef __RDR_NETTLECOMPAT_H__
#define __RDR_NETTLECOMPAT_H__

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <nettle/version.h>
#include <nettle/eax.h>
#include <nettle/md5.h>
#include <nettle/sha1.h>
#include <nettle/sha2.h>

#if NETTLE_VERSION_MAJOR >= 4

#define NETTLE_COMPAT_DIGEST_N(name, size)                              \
  static inline void name##_digest_n(struct name##_ctx* ctx,           \
                                     size_t length, uint8_t* digest)   \
  {                                                                     \
    if (length >= (size)) {                                             \
      name##_digest(ctx, digest);                                       \
      return;                                                           \
    }                                                                   \
    uint8_t full[(size)];                                               \
    name##_digest(ctx, full);                                           \
    memcpy(digest, full, length);                                       \
  }

NETTLE_COMPAT_DIGEST_N(md5, MD5_DIGEST_SIZE)
NETTLE_COMPAT_DIGEST_N(sha1, SHA1_DIGEST_SIZE)
NETTLE_COMPAT_DIGEST_N(sha256, SHA256_DIGEST_SIZE)

#undef NETTLE_COMPAT_DIGEST_N

#define EAX_DIGEST_N(ctx, encrypt, length, digest)                      \
  do {                                                                  \
    uint8_t eax_compat_full_[EAX_DIGEST_SIZE];                          \
    EAX_DIGEST(ctx, encrypt, eax_compat_full_);                         \
    memcpy((digest), eax_compat_full_, (length));                       \
  } while (0)

#else

static inline void md5_digest_n(struct md5_ctx* ctx,
                                size_t length, uint8_t* digest)
{
  md5_digest(ctx, length, digest);
}

static inline void sha1_digest_n(struct sha1_ctx* ctx,
                                 size_t length, uint8_t* digest)
{
  sha1_digest(ctx, length, digest);
}

static inline void sha256_digest_n(struct sha256_ctx* ctx,
                                   size_t length, uint8_t* digest)
{
  sha256_digest(ctx, length, digest);
}

#define EAX_DIGEST_N(ctx, encrypt, length, digest)                      \
  EAX_DIGEST(ctx, encrypt, length, digest)

#endif

#endif
