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
// PQTLS - post-quantum key exchange policy for the GnuTLS based
// security types (CSecurityTLS and SSecurityTLS).
//
// "Required" means TLS 1.3 with a hybrid ML-KEM group (X25519-MLKEM768,
// SECP256R1-MLKEM768 or SECP384R1-MLKEM1024) and nothing else: no
// classical group, no pure ML-KEM group, no TLS 1.2. It is enforced
// twice, by the priority string and by checking the negotiated group
// after the handshake.
//

#ifndef __RFB_PQTLS_H__
#define __RFB_PQTLS_H__

#ifndef HAVE_GNUTLS
#error "This header should not be compiled without HAVE_GNUTLS defined"
#endif

#include <string>
#include <vector>

#include <gnutls/gnutls.h>

namespace rfb {
  namespace pqtls {

    // The hybrid groups accepted when post-quantum key exchange is
    // required, as GnuTLS names them, in order of preference.
    extern const char* const hybridGroups[];
    extern const unsigned numHybridGroups;

    // Whether the linked GnuTLS library supports the named group.
    bool isGroupSupported(const char* name);

    // The hybrid groups the linked GnuTLS library supports, in order
    // of preference. Empty for GnuTLS without ML-KEM (before 3.8.9, or
    // built without leancrypto).
    std::vector<std::string> supportedHybridGroups();

    // Whether a group is one of the hybrid groups above.
    bool isHybridGroup(gnutls_group_t group);

    // The text appended to a base priority string:
    // - requirePQ: TLS 1.3 only, and only the supported hybrid groups.
    //   Throws std::runtime_error if the library has none.
    // - otherwise: the anonymous key exchanges if anonKx, and if
    //   preferPQ and the library supports it, X25519-MLKEM768 put in
    //   front of the base priority's own groups.
    // basePriority is a custom priority string, or nullptr for the
    // library's default priority.
    std::string priorityAppend(const char* basePriority, bool anonKx,
                               bool requirePQ, bool preferPQ);

    // Set a session's priority: customPriority (when not empty) or the
    // library default, plus priorityAppend(). A custom priority is
    // kept and extended, never replaced.
    void setPriority(gnutls_session_t session, const char* customPriority,
                     bool anonKx, bool requirePQ, bool preferPQ);

    // The negotiated key exchange group's name, or "none".
    std::string groupName(gnutls_session_t session);

    // Called after the handshake. Logs the negotiated protocol and
    // group. If requirePQ, refuses (fatal alert, then
    // rfb::protocol_error) anything but TLS 1.3 with a hybrid group.
    void checkKeyExchange(gnutls_session_t session, bool requirePQ);

    // Load an ephemeral, self-signed ECDSA P-256 certificate (created
    // once per process) into cred. TLS 1.3 has no anonymous key
    // exchange, so the anonymous types (PQTLS*, and TLS* with
    // PQCMode=required) use TLS 1.3 with this certificate instead. The
    // client does not verify it: like anonymous TLS, these types do not
    // authenticate the server.
    void setEphemeralCertificate(gnutls_certificate_credentials_t cred);

  }
}

#endif
