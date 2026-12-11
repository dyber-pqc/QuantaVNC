/* Copyright (C) 2026 Dyber, Inc. -- QuantaVNC PQC modifications
 *
 * This is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This software is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this software; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA  02111-1307,
 * USA.
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#ifndef HAVE_GNUTLS
#error "This source should not be compiled without HAVE_GNUTLS defined"
#endif

#include <string.h>
#include <time.h>

#include <stdexcept>

#include <core/LogWriter.h>
#include <core/string.h>

#include <rdr/TLSException.h>

#include <rfb/Exception.h>
#include <rfb/PQTLS.h>

#include <gnutls/crypto.h>
#include <gnutls/x509.h>

using namespace rfb;

static core::LogWriter vlog("PQTLS");

const char* const pqtls::hybridGroups[] = {
  "X25519-MLKEM768",
  "SECP256R1-MLKEM768",
  "SECP384R1-MLKEM1024",
};

const unsigned pqtls::numHybridGroups =
  sizeof(pqtls::hybridGroups) / sizeof(pqtls::hybridGroups[0]);

static const char anonKxPriority[] = "+ANON-ECDH:+ANON-DH";

bool pqtls::isGroupSupported(const char* name)
{
  gnutls_group_t id;
  const gnutls_group_t* list;

  id = gnutls_group_get_id(name);
  if (id == GNUTLS_GROUP_INVALID)
    return false;

  // A name the library knows is not necessarily a group it can use
  // (GnuTLS without leancrypto knows the ML-KEM names)
  list = gnutls_group_list();
  if (list == nullptr)
    return false;
  for (; *list != GNUTLS_GROUP_INVALID; list++) {
    if (*list == id)
      return true;
  }

  return false;
}

std::vector<std::string> pqtls::supportedHybridGroups()
{
  std::vector<std::string> groups;

  for (unsigned i = 0; i < numHybridGroups; i++) {
    if (isGroupSupported(hybridGroups[i]))
      groups.push_back(hybridGroups[i]);
  }

  return groups;
}

bool pqtls::isHybridGroup(gnutls_group_t group)
{
  const char* name;

  if (group == GNUTLS_GROUP_INVALID)
    return false;

  name = gnutls_group_get_name(group);
  if (name == nullptr)
    return false;

  for (unsigned i = 0; i < numHybridGroups; i++) {
    if (strcasecmp(name, hybridGroups[i]) == 0)
      return true;
  }

  return false;
}

// The groups of a priority string (nullptr: the library default), in
// its order of preference
static std::vector<unsigned> priorityGroups(const char* priority)
{
  std::vector<unsigned> groups;
  gnutls_priority_t cache;
  const char* err;
  const unsigned* list;
  int ret, count;

  cache = nullptr;
  ret = gnutls_priority_init(&cache, priority, &err);
  if ((ret != GNUTLS_E_SUCCESS) && (priority == nullptr)) {
    // Libraries that do not take nullptr for their default
    cache = nullptr;
    ret = gnutls_priority_init(&cache, "NORMAL", &err);
  }
  // A bad custom priority is reported when it is set on the session
  if (ret != GNUTLS_E_SUCCESS)
    return groups;

  count = gnutls_priority_group_list(cache, &list);
  for (int i = 0; i < count; i++)
    groups.push_back(list[i]);

  gnutls_priority_deinit(cache);

  return groups;
}

static void appendPriority(std::string& prio, const std::string& item)
{
  if (!prio.empty())
    prio += ":";
  prio += item;
}

std::string pqtls::priorityAppend(const char* basePriority, bool anonKx,
                                  bool requirePQ, bool preferPQ)
{
  std::string prio;

  if (requirePQ) {
    std::vector<std::string> hybrids;

    hybrids = supportedHybridGroups();
    if (hybrids.empty()) {
      throw std::runtime_error(core::format(
        "Post-quantum key exchange is required, but GnuTLS %s has no "
        "hybrid ML-KEM key exchange groups (GnuTLS 3.8.9 or later "
        "built with leancrypto is needed)", gnutls_check_version(nullptr)));
    }

    // TLS 1.3 only: the hybrid groups are TLS 1.3 groups, and TLS 1.2
    // could fall back to a classical key exchange. No anonymous key
    // exchange either, as it exists only up to TLS 1.2.
    prio = "-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL";
    for (const std::string& group : hybrids)
      appendPriority(prio, "+GROUP-" + group);

    return prio;
  }

  if (anonKx)
    appendPriority(prio, anonKxPriority);

  // Opportunistic: put X25519-MLKEM768 first, so that the client sends
  // a hybrid key share and a server that supports it picks it, but
  // keep every group of the base priority (in its order) as fallback.
  // Anonymous key exchange is TLS 1.2 only, so has no use for it.
  if (preferPQ && !anonKx && !isGroupSupported(hybridGroups[0])) {
    vlog.info("PQC groups not supported by GnuTLS %s, using classical "
              "groups only", gnutls_check_version(nullptr));
  } else if (preferPQ && !anonKx) {
    std::vector<unsigned> groups;

    appendPriority(prio, "-GROUP-ALL");
    appendPriority(prio, std::string("+GROUP-") + hybridGroups[0]);

    groups = priorityGroups(basePriority);
    for (unsigned group : groups) {
      const char* name;

      name = gnutls_group_get_name((gnutls_group_t)group);
      if (name == nullptr)
        continue;
      if (strcasecmp(name, hybridGroups[0]) == 0)
        continue;
      appendPriority(prio, std::string("+GROUP-") + name);
    }
  }

  return prio;
}

void pqtls::setPriority(gnutls_session_t session, const char* customPriority,
                        bool anonKx, bool requirePQ, bool preferPQ)
{
  bool custom;
  std::string extra;
  const char* err;
  int ret;

  custom = (customPriority != nullptr) && (customPriority[0] != '\0');

  extra = priorityAppend(custom ? customPriority : nullptr,
                         anonKx, requirePQ, preferPQ);

  err = nullptr;

  if (custom) {
    std::string prio;

    prio = customPriority;
    if (!extra.empty()) {
      prio += ":";
      prio += extra;
    }

    ret = gnutls_priority_set_direct(session, prio.c_str(), &err);
    if (ret != GNUTLS_E_SUCCESS) {
      if ((ret == GNUTLS_E_INVALID_REQUEST) && (err != nullptr))
        vlog.error("GnuTLS priority syntax error at: %s", err);
      throw rdr::tls_error("gnutls_priority_set_direct()", ret);
    }
  } else if (!extra.empty()) {
#if GNUTLS_VERSION_NUMBER >= 0x030603
    ret = gnutls_set_default_priority_append(session, extra.c_str(), &err, 0);
    if (ret != GNUTLS_E_SUCCESS) {
      if ((ret == GNUTLS_E_INVALID_REQUEST) && (err != nullptr))
        vlog.error("GnuTLS priority syntax error at: %s", err);
      throw rdr::tls_error("gnutls_set_default_priority_append()", ret);
    }
#else
    std::string prio;

    // We don't know what the system default priority is, so we guess
    // it's what upstream GnuTLS has
    prio = "NORMAL:";
    prio += extra;

    ret = gnutls_priority_set_direct(session, prio.c_str(), &err);
    if (ret != GNUTLS_E_SUCCESS) {
      if ((ret == GNUTLS_E_INVALID_REQUEST) && (err != nullptr))
        vlog.error("GnuTLS priority syntax error at: %s", err);
      throw rdr::tls_error("gnutls_priority_set_direct()", ret);
    }
#endif
  }

  if (requirePQ)
    vlog.debug("Post-quantum key exchange required: TLS 1.3, %s",
               extra.c_str());
}

std::string pqtls::groupName(gnutls_session_t session)
{
  gnutls_group_t group;
  const char* name;

  group = gnutls_group_get(session);
  if (group == GNUTLS_GROUP_INVALID)
    return "none";

  name = gnutls_group_get_name(group);
  if (name == nullptr)
    return "unknown";

  return name;
}

void pqtls::checkKeyExchange(gnutls_session_t session, bool requirePQ)
{
  gnutls_protocol_t version;
  const char* versionName;
  std::string group;

  version = gnutls_protocol_get_version(session);
  versionName = gnutls_protocol_get_name(version);
  if (versionName == nullptr)
    versionName = "unknown TLS version";
  group = groupName(session);

  vlog.info("TLS key exchange: %s, group %s", versionName, group.c_str());

  if (!requirePQ)
    return;

  if (version != GNUTLS_TLS1_3) {
    gnutls_alert_send(session, GNUTLS_AL_FATAL,
                      GNUTLS_A_INSUFFICIENT_SECURITY);
    throw protocol_error(core::format(
      "Post-quantum key exchange is required, but %s was negotiated "
      "instead of TLS 1.3", versionName));
  }

  if (!isHybridGroup(gnutls_group_get(session))) {
    gnutls_alert_send(session, GNUTLS_AL_FATAL,
                      GNUTLS_A_INSUFFICIENT_SECURITY);
    throw protocol_error(core::format(
      "Post-quantum key exchange is required, but key exchange group %s "
      "was negotiated instead of a hybrid ML-KEM group", group.c_str()));
  }
}

namespace {
  struct EphemeralCertificate {
    std::string cert;
    std::string key;
    std::string error;
  };
}

static EphemeralCertificate makeEphemeralCertificate()
{
  EphemeralCertificate result;
  gnutls_x509_privkey_t key;
  gnutls_x509_crt_t crt;
  gnutls_datum_t certPEM, keyPEM;
  unsigned char serial[16];
  static const char cn[] = "QuantaVNC ephemeral";
  time_t now;
  int ret;

  key = nullptr;
  crt = nullptr;
  certPEM.data = nullptr;
  keyPEM.data = nullptr;

  now = time(nullptr);

  ret = gnutls_x509_privkey_init(&key);
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_x509_privkey_generate(key, GNUTLS_PK_ECDSA,
                                       GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1),
                                       0);
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_x509_crt_init(&crt);
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_x509_crt_set_version(crt, 3);
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_rnd(GNUTLS_RND_NONCE, serial, sizeof(serial));
  if (ret == GNUTLS_E_SUCCESS) {
    serial[0] &= 0x7f; // positive
    ret = gnutls_x509_crt_set_serial(crt, serial, sizeof(serial));
  }
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_x509_crt_set_activation_time(crt, now - 60 * 60);
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_x509_crt_set_expiration_time(crt, now + 10 * 365 * 24 * 60 * 60);
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_x509_crt_set_dn_by_oid(crt, GNUTLS_OID_X520_COMMON_NAME, 0,
                                        cn, sizeof(cn) - 1);
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_x509_crt_set_key(crt, key);
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_x509_crt_set_key_usage(crt, GNUTLS_KEY_DIGITAL_SIGNATURE);
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_x509_crt_sign2(crt, crt, key, GNUTLS_DIG_SHA256, 0);
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_x509_crt_export2(crt, GNUTLS_X509_FMT_PEM, &certPEM);
  if (ret == GNUTLS_E_SUCCESS)
    ret = gnutls_x509_privkey_export2(key, GNUTLS_X509_FMT_PEM, &keyPEM);

  if (ret == GNUTLS_E_SUCCESS) {
    result.cert.assign((const char*)certPEM.data, certPEM.size);
    result.key.assign((const char*)keyPEM.data, keyPEM.size);
  } else {
    result.error = gnutls_strerror(ret);
  }

  gnutls_free(certPEM.data);
  gnutls_free(keyPEM.data);
  if (crt)
    gnutls_x509_crt_deinit(crt);
  if (key)
    gnutls_x509_privkey_deinit(key);

  return result;
}

void pqtls::setEphemeralCertificate(gnutls_certificate_credentials_t cred)
{
  // Created once, on first use (thread safe since C++11)
  static const EphemeralCertificate ephemeral = makeEphemeralCertificate();
  gnutls_datum_t cert, key;
  int ret;

  if (!ephemeral.error.empty()) {
    throw std::runtime_error("Could not create the ephemeral TLS "
                             "certificate: " + ephemeral.error);
  }

  cert.data = (unsigned char*)ephemeral.cert.data();
  cert.size = ephemeral.cert.size();
  key.data = (unsigned char*)ephemeral.key.data();
  key.size = ephemeral.key.size();

  ret = gnutls_certificate_set_x509_key_mem(cred, &cert, &key,
                                            GNUTLS_X509_FMT_PEM);
  if (ret != GNUTLS_E_SUCCESS)
    throw rdr::tls_error("gnutls_certificate_set_x509_key_mem()", ret);
}
