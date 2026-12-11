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

//
// Tests of the post-quantum key exchange policy (rfb/PQTLS.h) that
// CSecurityTLS and SSecurityTLS use, with real GnuTLS handshakes between
// a client and a server session over an in-memory transport.
//
// Tests that need hybrid ML-KEM groups are skipped when the linked
// GnuTLS has none (GnuTLS before 3.8.9, or without leancrypto), unless
// QUANTAVNC_EXPECT_PQ_TLS is set, which makes them fail instead (the
// CI job built against GnuTLS 3.8.14 with leancrypto sets it).
//

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <deque>
#include <stdexcept>
#include <string>

#include <gtest/gtest.h>

#include <rfb/Exception.h>
#include <rfb/PQTLS.h>

#include <gnutls/gnutls.h>

namespace {

  struct Channel {
    std::deque<unsigned char> data;
  };

  struct Endpoint {
    gnutls_session_t session;
    Channel* in;
    Channel* out;
  };

  ssize_t pushData(gnutls_transport_ptr_t ptr, const void* buf, size_t len)
  {
    Endpoint* ep = static_cast<Endpoint*>(ptr);
    const unsigned char* p = static_cast<const unsigned char*>(buf);
    ep->out->data.insert(ep->out->data.end(), p, p + len);
    return (ssize_t)len;
  }

  ssize_t pullData(gnutls_transport_ptr_t ptr, void* buf, size_t len)
  {
    Endpoint* ep = static_cast<Endpoint*>(ptr);
    size_t n;

    if (ep->in->data.empty()) {
      gnutls_transport_set_errno(ep->session, EAGAIN);
      return -1;
    }

    n = std::min(len, ep->in->data.size());
    std::copy(ep->in->data.begin(), ep->in->data.begin() + n,
              static_cast<unsigned char*>(buf));
    ep->in->data.erase(ep->in->data.begin(), ep->in->data.begin() + n);
    return (ssize_t)n;
  }

  // How one side is set up, the way CSecurityTLS/SSecurityTLS do it
  struct Side {
    const char* priority;  // GnuTLSPriority ("" for the default)
    bool anon;             // anonymous type (TLSNone, PQTLSNone, ...)
    bool requirePQ;        // PQ key exchange required
    bool preferPQ;         // liboqs build: hybrid group first
  };

  const Side classicDefault = { "", false, false, false };
  const Side preferred = { "", false, false, true };
  const Side required = { "", false, true, true };

  class Pair {
  public:
    Pair() : client(nullptr), server(nullptr),
             clientCert(nullptr), serverCert(nullptr),
             clientAnon(nullptr), serverAnon(nullptr) {}

    ~Pair()
    {
      if (client)
        gnutls_deinit(client);
      if (server)
        gnutls_deinit(server);
      if (clientCert)
        gnutls_certificate_free_credentials(clientCert);
      if (serverCert)
        gnutls_certificate_free_credentials(serverCert);
      if (clientAnon)
        gnutls_anon_free_client_credentials(clientAnon);
      if (serverAnon)
        gnutls_anon_free_server_credentials(serverAnon);
    }

    // Set up both sessions; throws what setPriority() throws
    void setup(const Side& c, const Side& s)
    {
      ASSERT_EQ(gnutls_init(&client, GNUTLS_CLIENT), GNUTLS_E_SUCCESS);
      ASSERT_EQ(gnutls_init(&server, GNUTLS_SERVER), GNUTLS_E_SUCCESS);
      ASSERT_EQ(gnutls_set_default_priority(client), GNUTLS_E_SUCCESS);
      ASSERT_EQ(gnutls_set_default_priority(server), GNUTLS_E_SUCCESS);

      rfb::pqtls::setPriority(client, c.priority, c.anon && !c.requirePQ,
                              c.requirePQ, c.preferPQ);
      rfb::pqtls::setPriority(server, s.priority, s.anon && !s.requirePQ,
                              s.requirePQ, s.preferPQ);

      // Client credentials
      if (c.anon && !c.requirePQ) {
        ASSERT_EQ(gnutls_anon_allocate_client_credentials(&clientAnon),
                  GNUTLS_E_SUCCESS);
        ASSERT_EQ(gnutls_credentials_set(client, GNUTLS_CRD_ANON,
                                         clientAnon), GNUTLS_E_SUCCESS);
      } else {
        // No trust store, like the anonymous PQ types; nothing here
        // verifies the certificate
        ASSERT_EQ(gnutls_certificate_allocate_credentials(&clientCert),
                  GNUTLS_E_SUCCESS);
        ASSERT_EQ(gnutls_credentials_set(client, GNUTLS_CRD_CERTIFICATE,
                                         clientCert), GNUTLS_E_SUCCESS);
      }

      // Server credentials
      if (s.anon && !s.requirePQ) {
        ASSERT_EQ(gnutls_anon_allocate_server_credentials(&serverAnon),
                  GNUTLS_E_SUCCESS);
        ASSERT_EQ(gnutls_credentials_set(server, GNUTLS_CRD_ANON,
                                         serverAnon), GNUTLS_E_SUCCESS);
      } else {
        ASSERT_EQ(gnutls_certificate_allocate_credentials(&serverCert),
                  GNUTLS_E_SUCCESS);
        rfb::pqtls::setEphemeralCertificate(serverCert);
        ASSERT_EQ(gnutls_credentials_set(server, GNUTLS_CRD_CERTIFICATE,
                                         serverCert), GNUTLS_E_SUCCESS);
      }

      clientEnd.session = client;
      clientEnd.in = &toClient;
      clientEnd.out = &toServer;
      serverEnd.session = server;
      serverEnd.in = &toServer;
      serverEnd.out = &toClient;

      gnutls_transport_set_push_function(client, pushData);
      gnutls_transport_set_pull_function(client, pullData);
      gnutls_transport_set_ptr(client, &clientEnd);
      gnutls_transport_set_push_function(server, pushData);
      gnutls_transport_set_pull_function(server, pullData);
      gnutls_transport_set_ptr(server, &serverEnd);
    }

    // Run both handshakes to completion or failure
    bool handshake()
    {
      int c = GNUTLS_E_AGAIN, s = GNUTLS_E_AGAIN;

      for (int i = 0; i < 100; i++) {
        if (c != GNUTLS_E_SUCCESS) {
          c = gnutls_handshake(client);
          if ((c < 0) && gnutls_error_is_fatal(c))
            break;
        }
        if (s != GNUTLS_E_SUCCESS) {
          s = gnutls_handshake(server);
          if ((s < 0) && gnutls_error_is_fatal(s))
            break;
        }
        if ((c == GNUTLS_E_SUCCESS) && (s == GNUTLS_E_SUCCESS))
          return true;
      }

      clientError = c;
      serverError = s;
      return false;
    }

    std::string errors() const
    {
      return std::string("client: ") + gnutls_strerror(clientError) +
             ", server: " + gnutls_strerror(serverError);
    }

    gnutls_session_t client, server;
    int clientError = GNUTLS_E_SUCCESS, serverError = GNUTLS_E_SUCCESS;

  private:
    gnutls_certificate_credentials_t clientCert, serverCert;
    gnutls_anon_client_credentials_t clientAnon;
    gnutls_anon_server_credentials_t serverAnon;
    Channel toClient, toServer;
    Endpoint clientEnd, serverEnd;
  };

  bool haveHybrids()
  {
    return !rfb::pqtls::supportedHybridGroups().empty();
  }

  bool pqExpected()
  {
    const char* env = getenv("QUANTAVNC_EXPECT_PQ_TLS");
    return (env != nullptr) && (env[0] != '\0') && (strcmp(env, "0") != 0);
  }

  // Whether a priority string's groups are all hybrid and its only
  // protocol is TLS 1.3
  void expectHybridOnly(const std::string& prio)
  {
    gnutls_priority_t cache = nullptr;
    const char* err = nullptr;
    const unsigned* list;
    int count;

    ASSERT_EQ(gnutls_priority_init(&cache, prio.c_str(), &err),
              GNUTLS_E_SUCCESS) << prio << " rejected at " << (err ? err : "?");

    count = gnutls_priority_group_list(cache, &list);
    EXPECT_GT(count, 0);
    for (int i = 0; i < count; i++) {
      EXPECT_TRUE(rfb::pqtls::isHybridGroup((gnutls_group_t)list[i]))
        << gnutls_group_get_name((gnutls_group_t)list[i]) << " in " << prio;
    }

    count = gnutls_priority_protocol_list(cache, &list);
    EXPECT_GT(count, 0);
    for (int i = 0; i < count; i++)
      EXPECT_EQ(list[i], (unsigned)GNUTLS_TLS1_3) << prio;

    gnutls_priority_deinit(cache);
  }

}

#define REQUIRE_HYBRID_GROUPS()                                         \
  do {                                                                  \
    if (!haveHybrids()) {                                               \
      if (pqExpected())                                                 \
        FAIL() << "QUANTAVNC_EXPECT_PQ_TLS is set, but GnuTLS "         \
               << gnutls_check_version(nullptr)                         \
               << " has no hybrid ML-KEM groups";                       \
      GTEST_SKIP() << "GnuTLS " << gnutls_check_version(nullptr)        \
                   << " has no hybrid ML-KEM groups";                   \
    }                                                                   \
  } while (0)

// --- The library ---

TEST(PQTLS, LibraryCapabilities)
{
  std::string groups;

  for (const std::string& g : rfb::pqtls::supportedHybridGroups())
    groups += " " + g;
  printf("GnuTLS %s, hybrid groups:%s\n", gnutls_check_version(nullptr),
         groups.empty() ? " none" : groups.c_str());

  if (pqExpected()) {
    EXPECT_TRUE(rfb::pqtls::isGroupSupported("X25519-MLKEM768"));
    EXPECT_TRUE(rfb::pqtls::isGroupSupported("SECP256R1-MLKEM768"));
    EXPECT_TRUE(rfb::pqtls::isGroupSupported("SECP384R1-MLKEM1024"));
  }
}

TEST(PQTLS, HybridGroupClassification)
{
  EXPECT_FALSE(rfb::pqtls::isHybridGroup(GNUTLS_GROUP_INVALID));
  EXPECT_FALSE(rfb::pqtls::isHybridGroup(GNUTLS_GROUP_X25519));
  EXPECT_FALSE(rfb::pqtls::isHybridGroup(GNUTLS_GROUP_SECP256R1));
  EXPECT_FALSE(rfb::pqtls::isHybridGroup(GNUTLS_GROUP_FFDHE2048));

  // Pure ML-KEM is never accepted, only the hybrids
  gnutls_group_t pure = gnutls_group_get_id("MLKEM768");
  if (pure != GNUTLS_GROUP_INVALID) {
    EXPECT_FALSE(rfb::pqtls::isHybridGroup(pure));
  }
  pure = gnutls_group_get_id("MLKEM1024");
  if (pure != GNUTLS_GROUP_INVALID) {
    EXPECT_FALSE(rfb::pqtls::isHybridGroup(pure));
  }

  for (unsigned i = 0; i < rfb::pqtls::numHybridGroups; i++) {
    gnutls_group_t g = gnutls_group_get_id(rfb::pqtls::hybridGroups[i]);
    if (g != GNUTLS_GROUP_INVALID) {
      EXPECT_TRUE(rfb::pqtls::isHybridGroup(g)) << rfb::pqtls::hybridGroups[i];
    }
  }
}

// --- Priority strings ---

TEST(PQTLS, RequiredPriorityWithoutHybridGroupsFails)
{
  if (haveHybrids())
    GTEST_SKIP() << "GnuTLS has hybrid groups";

  // Fail closed: no priority string that would allow classical groups
  EXPECT_THROW(rfb::pqtls::priorityAppend(nullptr, false, true, true),
               std::runtime_error);
}

TEST(PQTLS, RequiredPriorityIsTLS13HybridOnly)
{
  REQUIRE_HYBRID_GROUPS();

  std::string extra = rfb::pqtls::priorityAppend(nullptr, false, true, true);
  EXPECT_NE(extra.find("+GROUP-X25519-MLKEM768"), std::string::npos);
  EXPECT_EQ(extra.find("ANON"), std::string::npos);
  EXPECT_EQ(extra.find(":+GROUP-MLKEM"), std::string::npos);

  expectHybridOnly("NORMAL:" + extra);

  // Also on top of a custom priority that enables classical groups and
  // TLS 1.2
  std::string custom = "NORMAL:+VERS-TLS1.2:+GROUP-X25519:+GROUP-SECP256R1";
  extra = rfb::pqtls::priorityAppend(custom.c_str(), false, true, true);
  expectHybridOnly(custom + ":" + extra);

  // And when anonymous key exchange was asked for
  extra = rfb::pqtls::priorityAppend(nullptr, true, true, true);
  EXPECT_EQ(extra.find("ANON"), std::string::npos);
}

TEST(PQTLS, PreferredPriorityPutsHybridFirstAndKeepsGroups)
{
  REQUIRE_HYBRID_GROUPS();

  std::string custom = "NORMAL:-GROUP-ALL:+GROUP-SECP384R1:+GROUP-X25519";
  std::string prio = custom + ":" +
    rfb::pqtls::priorityAppend(custom.c_str(), false, false, true);

  gnutls_priority_t cache = nullptr;
  const char* err = nullptr;
  const unsigned* list;
  ASSERT_EQ(gnutls_priority_init(&cache, prio.c_str(), &err),
            GNUTLS_E_SUCCESS) << prio;
  int count = gnutls_priority_group_list(cache, &list);
  ASSERT_EQ(count, 3) << prio;
  EXPECT_STREQ(gnutls_group_get_name((gnutls_group_t)list[0]), "X25519-MLKEM768");
  EXPECT_EQ(list[1], (unsigned)GNUTLS_GROUP_SECP384R1);
  EXPECT_EQ(list[2], (unsigned)GNUTLS_GROUP_X25519);
  gnutls_priority_deinit(cache);
}

TEST(PQTLS, AnonymousPriorityHasNoPQGroup)
{
  std::string extra = rfb::pqtls::priorityAppend(nullptr, true, false, true);
  EXPECT_EQ(extra, "+ANON-ECDH:+ANON-DH");
}

TEST(PQTLS, NoAdditionsWithoutPQ)
{
  EXPECT_EQ(rfb::pqtls::priorityAppend(nullptr, false, false, false), "");
  EXPECT_EQ(rfb::pqtls::priorityAppend("NORMAL", false, false, false), "");
}

// --- Handshakes: the negotiated group is checked ---

TEST(PQTLS, CheckRefusesClassicalGroup)
{
  Pair p;
  Side classical = { "NORMAL:-GROUP-ALL:+GROUP-X25519", false, false, false };
  ASSERT_NO_FATAL_FAILURE(p.setup(classical, classicDefault));
  ASSERT_TRUE(p.handshake()) << p.errors();
  EXPECT_EQ(rfb::pqtls::groupName(p.client), "X25519");

  EXPECT_NO_THROW(rfb::pqtls::checkKeyExchange(p.client, false));
  EXPECT_THROW(rfb::pqtls::checkKeyExchange(p.client, true),
               rfb::protocol_error);
  EXPECT_THROW(rfb::pqtls::checkKeyExchange(p.server, true),
               rfb::protocol_error);
}

TEST(PQTLS, CheckRefusesTLS12)
{
  Pair p;
  Side tls12 = { "NORMAL:-VERS-ALL:+VERS-TLS1.2", false, false, false };
  ASSERT_NO_FATAL_FAILURE(p.setup(tls12, classicDefault));
  ASSERT_TRUE(p.handshake()) << p.errors();
  EXPECT_EQ(gnutls_protocol_get_version(p.client), GNUTLS_TLS1_2);

  EXPECT_THROW(rfb::pqtls::checkKeyExchange(p.client, true),
               rfb::protocol_error);
}

// --- Handshakes: PQ required ---

TEST(PQTLS, RequiredClientRefusesClassicalServer)
{
  Pair p;
  Side classical = { "NORMAL:-GROUP-ALL:+GROUP-X25519:+GROUP-SECP256R1",
                     false, false, false };
  bool connected = false;

  // Without hybrid groups, setting up the client already fails;
  // with them, the handshake does
  try {
    p.setup(required, classical);
    if (!HasFatalFailure())
      connected = p.handshake();
  } catch (std::runtime_error&) {
    EXPECT_FALSE(haveHybrids());
  }
  EXPECT_FALSE(connected);
}

TEST(PQTLS, RequiredServerRefusesClassicalClient)
{
  Pair p;
  Side classical = { "NORMAL:-GROUP-ALL:+GROUP-X25519:+GROUP-SECP256R1",
                     false, false, false };
  bool connected = false;

  try {
    p.setup(classical, required);
    if (!HasFatalFailure())
      connected = p.handshake();
  } catch (std::runtime_error&) {
    EXPECT_FALSE(haveHybrids());
  }
  EXPECT_FALSE(connected);
}

TEST(PQTLS, RequiredServerRefusesTLS12Client)
{
  REQUIRE_HYBRID_GROUPS();

  Pair p;
  Side tls12 = { "NORMAL:-VERS-ALL:+VERS-TLS1.2", false, false, true };
  ASSERT_NO_FATAL_FAILURE(p.setup(tls12, required));
  EXPECT_FALSE(p.handshake());
}

TEST(PQTLS, RequiredBothSidesNegotiateHybrid)
{
  REQUIRE_HYBRID_GROUPS();

  Pair p;
  ASSERT_NO_FATAL_FAILURE(p.setup(required, required));
  ASSERT_TRUE(p.handshake()) << p.errors();
  EXPECT_EQ(gnutls_protocol_get_version(p.client), GNUTLS_TLS1_3);
  EXPECT_EQ(rfb::pqtls::groupName(p.client), "X25519-MLKEM768");
  EXPECT_NO_THROW(rfb::pqtls::checkKeyExchange(p.client, true));
  EXPECT_NO_THROW(rfb::pqtls::checkKeyExchange(p.server, true));
}

TEST(PQTLS, RequiredClientWithDefaultServer)
{
  REQUIRE_HYBRID_GROUPS();

  // A server that just supports the hybrid groups (GnuTLS defaults plus
  // the group, as an older QuantaVNC or a liboqs build offers it)
  Side server = { "NORMAL:+GROUP-X25519-MLKEM768", false, false, false };
  Pair p;
  ASSERT_NO_FATAL_FAILURE(p.setup(required, server));
  ASSERT_TRUE(p.handshake()) << p.errors();
  EXPECT_NO_THROW(rfb::pqtls::checkKeyExchange(p.client, true));
}

TEST(PQTLS, RequiredHonorsCustomPriority)
{
  REQUIRE_HYBRID_GROUPS();

  // The custom priority's other settings stay (here: the server only
  // takes AES-256-GCM); PQ required only narrows versions and groups
  Side client = { "NORMAL:-CIPHER-ALL:+AES-256-GCM", false, true, true };
  Side server = { "NORMAL:-CIPHER-ALL:+AES-256-GCM", false, true, true };
  Pair p;
  ASSERT_NO_FATAL_FAILURE(p.setup(client, server));
  ASSERT_TRUE(p.handshake()) << p.errors();
  EXPECT_EQ(gnutls_cipher_get(p.client), GNUTLS_CIPHER_AES_256_GCM);
  EXPECT_NO_THROW(rfb::pqtls::checkKeyExchange(p.client, true));
}

// --- Handshakes: the anonymous PQ types ---

TEST(PQTLS, AnonymousKeyExchangeCannotBeTLS13)
{
  REQUIRE_HYBRID_GROUPS();

  // Why the anonymous types use an ephemeral certificate when PQ is
  // required: anonymous credentials with a TLS 1.3 only priority
  // cannot complete a handshake
  Pair p;
  Side anonClient = { "", true, false, false };
  Side anonServer = { "", true, false, false };
  ASSERT_NO_FATAL_FAILURE(p.setup(anonClient, anonServer));
  ASSERT_EQ(gnutls_priority_set_direct(p.client,
              ("NORMAL:+ANON-ECDH:" +
               rfb::pqtls::priorityAppend(nullptr, false, true, true)).c_str(),
              nullptr), GNUTLS_E_SUCCESS);
  EXPECT_FALSE(p.handshake());
}

TEST(PQTLS, AnonymousRequiredUsesEphemeralCertificate)
{
  REQUIRE_HYBRID_GROUPS();

  // PQTLSNone/Vnc/Plain: client and server both anonymous, PQ required
  Side anonRequired = { "", true, true, true };
  Pair p;
  ASSERT_NO_FATAL_FAILURE(p.setup(anonRequired, anonRequired));
  ASSERT_TRUE(p.handshake()) << p.errors();
  EXPECT_EQ(gnutls_certificate_type_get(p.client), GNUTLS_CRT_X509);
  EXPECT_NO_THROW(rfb::pqtls::checkKeyExchange(p.client, true));
  EXPECT_NO_THROW(rfb::pqtls::checkKeyExchange(p.server, true));
}

TEST(PQTLS, AnonymousWithoutPQStillWorks)
{
  // TLSNone/TLSVnc/TLSPlain with PQCMode preferred: anonymous TLS 1.2
  Side anon = { "", true, false, true };
  Pair p;
  ASSERT_NO_FATAL_FAILURE(p.setup(anon, anon));
  ASSERT_TRUE(p.handshake()) << p.errors();
  EXPECT_TRUE(gnutls_kx_get(p.client) == GNUTLS_KX_ANON_ECDH ||
              gnutls_kx_get(p.client) == GNUTLS_KX_ANON_DH);
}

// --- Handshakes: preferred (opportunistic) ---

TEST(PQTLS, PreferredNegotiatesHybridWhenBothSupportIt)
{
  REQUIRE_HYBRID_GROUPS();

  Pair p;
  ASSERT_NO_FATAL_FAILURE(p.setup(preferred, preferred));
  ASSERT_TRUE(p.handshake()) << p.errors();
  EXPECT_EQ(rfb::pqtls::groupName(p.client), "X25519-MLKEM768");
}

TEST(PQTLS, PreferredFallsBackToClassical)
{
  Side classical = { "NORMAL:-GROUP-ALL:+GROUP-X25519", false, false, false };
  Pair p;
  ASSERT_NO_FATAL_FAILURE(p.setup(preferred, classical));
  ASSERT_TRUE(p.handshake()) << p.errors();
  EXPECT_EQ(rfb::pqtls::groupName(p.client), "X25519");
  EXPECT_NO_THROW(rfb::pqtls::checkKeyExchange(p.client, false));
}

// --- A custom GnuTLSPriority is honored ---

TEST(PQTLS, PreferredKeepsCustomPriority)
{
  // Before: liboqs builds replaced the custom priority with
  // "NORMAL:+GROUP-X25519-MLKEM768", so this negotiated TLS 1.3
  Side client = { "NORMAL:-VERS-ALL:+VERS-TLS1.2", false, false, true };
  Pair p;
  ASSERT_NO_FATAL_FAILURE(p.setup(client, classicDefault));
  ASSERT_TRUE(p.handshake()) << p.errors();
  EXPECT_EQ(gnutls_protocol_get_version(p.client), GNUTLS_TLS1_2);
}

TEST(PQTLS, PreferredKeepsCustomGroups)
{
  // The client's custom priority only allows SECP384R1 among the
  // classical groups; the server would rather use X25519
  Side client = { "NORMAL:-GROUP-ALL:+GROUP-SECP384R1", false, false, true };
  Side server = { "NORMAL:-GROUP-ALL:+GROUP-X25519:+GROUP-SECP384R1",
                  false, false, false };
  Pair p;
  ASSERT_NO_FATAL_FAILURE(p.setup(client, server));
  ASSERT_TRUE(p.handshake()) << p.errors();
  EXPECT_EQ(rfb::pqtls::groupName(p.client), "SECP384R1");
}
