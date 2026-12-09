/*
 * QuantaVNC - Post-Quantum Cryptography VNC Platform
 * Copyright (C) 2026 Dyber, Inc.
 *
 * Based on TigerVNC -- Copyright (C) 2009-2026 TigerVNC Team and contributors
 * See LICENCE.TXT for full license terms (GNU General Public License v2)
 *
 * This is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#ifndef HAVE_LIBOQS
#error "This source should not be compiled without HAVE_LIBOQS defined"
#endif

#include <string.h>
#include <stdio.h>
#include <errno.h>

#include <string>
#include <vector>

#ifdef WIN32
#include <windows.h>
#include <sddl.h>
#else
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#endif

#include <oqs/oqs.h>
#include <nettle/sha2.h>
#include <rdr/NettleCompat.h>

#include <core/LogWriter.h>

#include <rfb/PQCKeyStore.h>
#include <rfb/PQCSignature.h>

using namespace rfb;

static core::LogWriter vlog("PQCKeyStore");

// Look up the exact public/secret key sizes liboqs requires for a DSA
// algorithm. Returns false if the algorithm is unknown or unavailable.
static bool expectedKeyLengths(uint8_t dsaAlg, size_t* pkLen, size_t* skLen)
{
  const char* oqsName = pqdsaAlgOQSName(dsaAlg);
  if (!oqsName)
    return false;

  OQS_SIG* sig = OQS_SIG_new(oqsName);
  if (!sig)
    return false;

  *pkLen = sig->length_public_key;
  *skLen = sig->length_secret_key;
  OQS_SIG_free(sig);
  return true;
}

#ifdef WIN32

static bool writeAll(HANDLE h, const void* data, size_t len)
{
  const uint8_t* p = (const uint8_t*)data;
  while (len > 0) {
    DWORD chunk = len > 0x40000000 ? 0x40000000 : (DWORD)len;
    DWORD written = 0;
    if (!WriteFile(h, p, chunk, &written, nullptr) || written == 0)
      return false;
    p += written;
    len -= written;
  }
  return true;
}

#else

static bool writeAll(int fd, const void* data, size_t len)
{
  const uint8_t* p = (const uint8_t*)data;
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return false;
    }
    if (n == 0)
      return false;
    p += n;
    len -= (size_t)n;
  }
  return true;
}

// Best-effort flush of the directory entry so the rename is durable.
static void syncParentDir(const std::string& path)
{
  std::string dir;
  size_t slash = path.rfind('/');
  if (slash == std::string::npos)
    dir = ".";
  else if (slash == 0)
    dir = "/";
  else
    dir = path.substr(0, slash);

  int dfd = open(dir.c_str(), O_RDONLY);
  if (dfd < 0)
    return;
  fsync(dfd);
  close(dfd);
}

#endif

PQCKeyStore::PQCKeyStore()
  : pubKey(nullptr), secKey(nullptr),
    pubKeyLen(0), secKeyLen(0),
    algorithm(0), loaded(false)
{
}

PQCKeyStore::~PQCKeyStore()
{
  cleanup();
}

void PQCKeyStore::cleanup()
{
  if (secKey) {
    OQS_MEM_cleanse(secKey, secKeyLen);
    delete[] secKey;
    secKey = nullptr;
  }
  if (pubKey) {
    delete[] pubKey;
    pubKey = nullptr;
  }
  pubKeyLen = 0;
  secKeyLen = 0;
  loaded = false;
}

bool PQCKeyStore::loadOrGenerate(const char* keyPath, uint8_t dsaAlg)
{
  cleanup();

  // Try to load existing key
  if (loadFromFile(keyPath)) {
    if (algorithm == dsaAlg) {
      vlog.info("Loaded ML-DSA signing key from %s (algorithm: %s)",
                keyPath, pqdsaAlgDisplayName(algorithm));
      return true;
    }
    vlog.info("Existing key uses different algorithm, regenerating");
    cleanup();
  }

  // Generate new keypair
  if (!generateKeypair(dsaAlg))
    return false;

  // Save to file
  if (!saveToFile(keyPath)) {
    vlog.error("Failed to save signing key to %s", keyPath);
    // Key is still usable in memory for this session
  } else {
    vlog.info("Generated and saved new ML-DSA signing key to %s "
              "(algorithm: %s)", keyPath, pqdsaAlgDisplayName(dsaAlg));
  }

  return true;
}

bool PQCKeyStore::generateForTest(uint8_t dsaAlg)
{
  cleanup();
  return generateKeypair(dsaAlg);
}

bool PQCKeyStore::generateKeypair(uint8_t dsaAlg)
{
  const char* oqsName = pqdsaAlgOQSName(dsaAlg);
  if (!oqsName)
    return false;

  OQS_SIG* sig = OQS_SIG_new(oqsName);
  if (!sig)
    return false;

  pubKeyLen = sig->length_public_key;
  secKeyLen = sig->length_secret_key;
  pubKey = new uint8_t[pubKeyLen];
  secKey = new uint8_t[secKeyLen];

  if (OQS_SIG_keypair(sig, pubKey, secKey) != OQS_SUCCESS) {
    OQS_SIG_free(sig);
    cleanup();
    return false;
  }

  OQS_SIG_free(sig);
  algorithm = dsaAlg;
  loaded = true;
  return true;
}

bool PQCKeyStore::loadFromFile(const char* path)
{
  if (!path || path[0] == '\0')
    return false;

  FILE* f = fopen(path, "rb");
  if (!f)
    return false;

#ifndef WIN32
  struct stat st;
  if (fstat(fileno(f), &st) == 0 && (st.st_mode & (S_IRWXG | S_IRWXO)))
    vlog.error("Signing key file %s is accessible by other users "
               "(mode %03o); it should be 0600", path,
               (unsigned)(st.st_mode & 0777));
#endif

  // Read and verify header
  uint32_t magic;
  uint8_t version, algId;
  uint32_t pkLen, skLen;

  if (fread(&magic, 4, 1, f) != 1 || magic != MAGIC) {
    fclose(f);
    return false;
  }
  if (fread(&version, 1, 1, f) != 1 || version != VERSION) {
    fclose(f);
    return false;
  }
  if (fread(&algId, 1, 1, f) != 1) {
    fclose(f);
    return false;
  }

  // The stored key sizes must exactly match what liboqs expects for the
  // algorithm, otherwise later fixed-size OQS calls would read out of
  // bounds of the allocated key buffers.
  size_t expectedPkLen, expectedSkLen;
  if (!expectedKeyLengths(algId, &expectedPkLen, &expectedSkLen)) {
    vlog.error("Signing key file %s uses an unknown algorithm", path);
    fclose(f);
    return false;
  }

  if (fread(&pkLen, 4, 1, f) != 1 || pkLen != expectedPkLen) {
    vlog.error("Signing key file %s has an invalid public key length", path);
    fclose(f);
    return false;
  }

  pubKey = new uint8_t[pkLen];
  pubKeyLen = pkLen;
  if (fread(pubKey, 1, pkLen, f) != pkLen) {
    fclose(f);
    cleanup();
    return false;
  }

  if (fread(&skLen, 4, 1, f) != 1 || skLen != expectedSkLen) {
    vlog.error("Signing key file %s has an invalid secret key length", path);
    fclose(f);
    cleanup();
    return false;
  }

  secKey = new uint8_t[skLen];
  secKeyLen = skLen;
  if (fread(secKey, 1, skLen, f) != skLen) {
    fclose(f);
    cleanup();
    return false;
  }

  // Reject trailing garbage
  if (fgetc(f) != EOF) {
    vlog.error("Signing key file %s has unexpected trailing data", path);
    fclose(f);
    cleanup();
    return false;
  }

  fclose(f);
  algorithm = algId;
  loaded = true;
  return true;
}

// Writes the keypair atomically: the data goes to a new, uniquely named
// temporary file in the same directory that is created owner-only from the
// very first open, every write/flush/close is checked, and only then is the
// temporary file renamed over the destination. Any failure leaves the
// previous key file untouched and removes the temporary file.
bool PQCKeyStore::saveToFile(const char* path)
{
  if (!loaded || !pubKey || !secKey || !path || path[0] == '\0')
    return false;

  uint32_t magic = MAGIC;
  uint8_t version = VERSION;
  uint32_t pkLen = (uint32_t)pubKeyLen;
  uint32_t skLen = (uint32_t)secKeyLen;

#ifdef WIN32
  // Owner-only, non-inherited DACL applied at creation time
  PSECURITY_DESCRIPTOR sd = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
        "D:P(A;;FA;;;OW)", SDDL_REVISION_1, &sd, nullptr)) {
    vlog.error("Failed to build security descriptor for signing key");
    return false;
  }
  SECURITY_ATTRIBUTES sa;
  sa.nLength = sizeof(sa);
  sa.lpSecurityDescriptor = sd;
  sa.bInheritHandle = FALSE;

  std::string tmpPath;
  HANDLE h = INVALID_HANDLE_VALUE;
  for (int attempt = 0; attempt < 100; attempt++) {
    char suffix[64];
    snprintf(suffix, sizeof(suffix), ".tmp%lu.%lu.%d",
             (unsigned long)GetCurrentProcessId(),
             (unsigned long)GetTickCount(), attempt);
    tmpPath = std::string(path) + suffix;
    // CREATE_NEW fails if the name exists; share mode 0 prevents any
    // other handle from being opened while we write.
    h = CreateFileA(tmpPath.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE || GetLastError() != ERROR_FILE_EXISTS)
      break;
  }
  LocalFree(sd);

  if (h == INVALID_HANDLE_VALUE) {
    vlog.error("Failed to create temporary signing key file for %s", path);
    return false;
  }

  bool ok = true;
  ok = ok && writeAll(h, &magic, 4);
  ok = ok && writeAll(h, &version, 1);
  ok = ok && writeAll(h, &algorithm, 1);
  ok = ok && writeAll(h, &pkLen, 4);
  ok = ok && writeAll(h, pubKey, pubKeyLen);
  ok = ok && writeAll(h, &skLen, 4);
  ok = ok && writeAll(h, secKey, secKeyLen);
  ok = ok && FlushFileBuffers(h);
  if (!CloseHandle(h))
    ok = false;

  ok = ok && MoveFileExA(tmpPath.c_str(), path,
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
  if (!ok) {
    vlog.error("Failed to write signing key file %s", path);
    DeleteFileA(tmpPath.c_str());
    return false;
  }
  return true;
#else
  std::string tmpl = std::string(path) + ".XXXXXX";
  std::vector<char> tmpPath(tmpl.begin(), tmpl.end());
  tmpPath.push_back('\0');

  // mkstemp() creates the file with O_EXCL and mode 0600, so no other
  // user can ever obtain a descriptor to it.
  int fd = mkstemp(tmpPath.data());
  if (fd < 0) {
    vlog.error("Failed to create temporary signing key file for %s: %s",
               path, strerror(errno));
    return false;
  }

  bool ok = true;

  // Enforce and verify owner-only permissions before any secret is written
  struct stat st;
  if (fchmod(fd, S_IRUSR | S_IWUSR) != 0 || fstat(fd, &st) != 0 ||
      (st.st_mode & (S_IRWXG | S_IRWXO)) != 0 || st.st_uid != geteuid()) {
    vlog.error("Failed to restrict permissions on signing key file for %s",
               path);
    ok = false;
  }

  ok = ok && writeAll(fd, &magic, 4);
  ok = ok && writeAll(fd, &version, 1);
  ok = ok && writeAll(fd, &algorithm, 1);
  ok = ok && writeAll(fd, &pkLen, 4);
  ok = ok && writeAll(fd, pubKey, pubKeyLen);
  ok = ok && writeAll(fd, &skLen, 4);
  ok = ok && writeAll(fd, secKey, secKeyLen);
  ok = ok && fsync(fd) == 0;
  if (close(fd) != 0)
    ok = false;

  ok = ok && rename(tmpPath.data(), path) == 0;
  if (!ok) {
    vlog.error("Failed to write signing key file %s: %s", path,
               strerror(errno));
    unlink(tmpPath.data());
    return false;
  }

  syncParentDir(path);
  return true;
#endif
}

std::string PQCKeyStore::computeFingerprint() const
{
  if (!loaded || !pubKey)
    return "";

  uint8_t hash[32];
  struct sha256_ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, pubKeyLen, pubKey);
  sha256_digest_n(&ctx, 32, hash);

  char hex[97]; // 32 * 3 - 1 + null
  for (int i = 0; i < 32; i++) {
    snprintf(hex + i * 3, 4, "%02x%s", hash[i], i < 31 ? ":" : "");
  }
  return std::string(hex);
}

bool PQCKeyStore::sign(const uint8_t* msg, size_t msgLen,
                       uint8_t** outSig, size_t* outSigLen) const
{
  if (!loaded || !secKey)
    return false;

  const char* oqsName = pqdsaAlgOQSName(algorithm);
  if (!oqsName)
    return false;

  OQS_SIG* sig = OQS_SIG_new(oqsName);
  if (!sig)
    return false;

  // OQS_SIG_sign reads exactly length_secret_key bytes from secKey
  if (secKeyLen != sig->length_secret_key) {
    OQS_SIG_free(sig);
    return false;
  }

  *outSig = new uint8_t[sig->length_signature];
  *outSigLen = sig->length_signature;

  if (OQS_SIG_sign(sig, *outSig, outSigLen, msg, msgLen, secKey)
      != OQS_SUCCESS) {
    OQS_SIG_free(sig);
    delete[] *outSig;
    *outSig = nullptr;
    *outSigLen = 0;
    return false;
  }

  OQS_SIG_free(sig);
  return true;
}

bool PQCKeyStore::verify(uint8_t dsaAlg,
                         const uint8_t* pk, size_t pkLen,
                         const uint8_t* msg, size_t msgLen,
                         const uint8_t* signature, size_t sigLen)
{
  const char* oqsName = pqdsaAlgOQSName(dsaAlg);
  if (!oqsName)
    return false;

  OQS_SIG* sig = OQS_SIG_new(oqsName);
  if (!sig)
    return false;

  // Validate key length matches what liboqs expects
  if (pkLen != sig->length_public_key) {
    OQS_SIG_free(sig);
    return false;
  }

  OQS_STATUS rc = OQS_SIG_verify(sig, msg, msgLen, signature, sigLen, pk);
  OQS_SIG_free(sig);

  return rc == OQS_SUCCESS;
}
