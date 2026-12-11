/* Copyright (C) 2026 Dyber, Inc. -- QuantaVNC PQC modifications
 * Copyright (C) 2002-2005 RealVNC Ltd.  All Rights Reserved.
 * Copyright (C) 2010 TigerVNC Team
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

#include <assert.h>
#include <string.h>

#include <stdexcept>

#include <core/Configuration.h>
#include <core/string.h>

#include <rfb/CSecurityNone.h>
#include <rfb/CSecurityStack.h>
#include <rfb/CSecurityVeNCrypt.h>
#include <rfb/CSecurityVncAuth.h>
#include <rfb/CSecurityPlain.h>
#include <rfb/Security.h>
#include <rfb/SecurityClient.h>
#ifdef HAVE_GNUTLS
#include <rfb/CSecurityTLS.h>
#endif
#ifdef HAVE_NETTLE
#include <rfb/CSecurityRSAAES.h>
#include <rfb/CSecurityDH.h>
#include <rfb/CSecurityMSLogonII.h>
#endif
#ifdef HAVE_LIBOQS
#include <rfb/CSecurityPQKEM.h>
#endif

using namespace rfb;

core::EnumListParameter SecurityClient::secTypes
("SecurityTypes",
 "Specify which security scheme to use (None, VncAuth, Plain"
#ifdef HAVE_GNUTLS
 ", TLSNone, TLSVnc, TLSPlain, X509None, X509Vnc, X509Plain"
#endif
#ifdef HAVE_NETTLE
 ", RA2, RA2ne, RA2_256, RA2ne_256, DH, MSLogonII"
#endif
#ifdef HAVE_LIBOQS
 ", PQKEMNone, PQKEMVnc, PQKEMPlain"
#endif
#if defined(HAVE_LIBOQS) && defined(HAVE_GNUTLS)
 ", PQTLSNone, PQTLSVnc, PQTLSPlain, PQX509None, PQX509Vnc, PQX509Plain"
#endif
 ")",
 { "None", "VncAuth", "Plain",
#ifdef HAVE_GNUTLS
 "TLSNone", "TLSVnc", "TLSPlain", "X509None", "X509Vnc", "X509Plain",
#endif
#ifdef HAVE_NETTLE
 "RA2", "RA2ne", "RA2_256", "RA2ne_256", "DH", "MSLogonII",
#endif
#ifdef HAVE_LIBOQS
 "PQKEMNone", "PQKEMVnc", "PQKEMPlain",
#endif
#if defined(HAVE_LIBOQS) && defined(HAVE_GNUTLS)
 "PQTLSNone", "PQTLSVnc", "PQTLSPlain", "PQX509None", "PQX509Vnc", "PQX509Plain",
#endif
 },
 { "None", "VncAuth", "Plain",
#ifdef HAVE_GNUTLS
 "TLSNone", "TLSVnc", "TLSPlain", "X509None", "X509Vnc", "X509Plain",
#endif
#ifdef HAVE_NETTLE
 "RA2", "RA2ne", "RA2_256", "RA2ne_256", "DH", "MSLogonII",
#endif
#ifdef HAVE_LIBOQS
 "PQKEMNone", "PQKEMVnc", "PQKEMPlain",
#endif
#if defined(HAVE_LIBOQS) && defined(HAVE_GNUTLS)
 "PQTLSNone", "PQTLSVnc", "PQTLSPlain", "PQX509None", "PQX509Vnc", "PQX509Plain",
#endif
 });

core::StringParameter SecurityClient::pqcMode
("PQCMode",
 "Post-quantum key exchange policy: required (only post-quantum key "
 "exchange: the PQ security types, and the TLS and X509 types limited "
 "to TLS 1.3 with a hybrid ML-KEM group), preferred (whatever the "
 "server prefers among the enabled types), off (no PQ security types)",
 "preferred");

const std::list<uint32_t> SecurityClient::GetEnabledExtSecTypes()
{
  std::list<uint32_t> types = Security::GetEnabledExtSecTypes();
  return types;
}

void SecurityClient::applyPQCMode(const char* mode)
{
  std::list<uint32_t> types;
  bool required;

  if (strcasecmp(mode, "preferred") == 0) {
    pqKexRequired_ = false;
    return;
  } else if (strcasecmp(mode, "required") == 0) {
    required = true;
  } else if (strcasecmp(mode, "off") == 0) {
    required = false;
  } else {
    throw std::invalid_argument(core::format(
      "Invalid PQCMode \"%s\": use required, preferred or off", mode));
  }

  // Security::GetEnabledExtSecTypes() is every enabled type, in order,
  // except VeNCrypt itself, which GetEnabledSecTypes() adds back as
  // long as a VeNCrypt subtype is left
  for (uint32_t type : Security::GetEnabledExtSecTypes()) {
    bool keep;

    if (required)
      keep = isPQCType(type) || isTLSType(type);
    else
      keep = !isPQCType(type);

    if (keep)
      types.push_back(type);
  }

  SetSecTypes(types);
  pqKexRequired_ = required;
}

CSecurity* SecurityClient::GetCSecurity(CConnection* cc, uint32_t secType)
{
  if (!IsSupported(secType))
    goto bail;

  switch (secType) {
  case secTypeNone: return new CSecurityNone(cc);
  case secTypeVncAuth: return new CSecurityVncAuth(cc);
  case secTypeVeNCrypt: return new CSecurityVeNCrypt(cc, this);
  case secTypePlain: return new CSecurityPlain(cc);
#ifdef HAVE_GNUTLS
  case secTypeTLSNone:
    return new CSecurityStack(cc, secTypeTLSNone,
                              new CSecurityTLS(cc, true, pqKexRequired_));
  case secTypeTLSVnc:
    return new CSecurityStack(cc, secTypeTLSVnc,
                              new CSecurityTLS(cc, true, pqKexRequired_),
                              new CSecurityVncAuth(cc));
  case secTypeTLSPlain:
    return new CSecurityStack(cc, secTypeTLSPlain,
                              new CSecurityTLS(cc, true, pqKexRequired_),
                              new CSecurityPlain(cc));
  case secTypeX509None:
    return new CSecurityStack(cc, secTypeX509None,
                              new CSecurityTLS(cc, false, pqKexRequired_));
  case secTypeX509Vnc:
    return new CSecurityStack(cc, secTypeX509Vnc,
                              new CSecurityTLS(cc, false, pqKexRequired_),
                              new CSecurityVncAuth(cc));
  case secTypeX509Plain:
    return new CSecurityStack(cc, secTypeX509Plain,
                              new CSecurityTLS(cc, false, pqKexRequired_),
                              new CSecurityPlain(cc));
#endif
#ifdef HAVE_NETTLE
  case secTypeRA2:
    return new CSecurityRSAAES(cc, secTypeRA2, 128, true);
  case secTypeRA2ne:
    return new CSecurityRSAAES(cc, secTypeRA2ne, 128, false);
  case secTypeRA256:
    return new CSecurityRSAAES(cc, secTypeRA256, 256, true);
  case secTypeRAne256:
    return new CSecurityRSAAES(cc, secTypeRAne256, 256, false);
  case secTypeDH:
    return new CSecurityDH(cc);
  case secTypeMSLogonII:
    return new CSecurityMSLogonII(cc);
#endif
#ifdef HAVE_LIBOQS
  case secTypePQKEMNone:
    return new CSecurityPQKEM(cc, secTypePQKEMNone, true);
  case secTypePQKEMVnc:
    return new CSecurityPQKEM(cc, secTypePQKEMVnc, true);
  case secTypePQKEMPlain:
    return new CSecurityPQKEM(cc, secTypePQKEMPlain, true);
#endif
#if defined(HAVE_LIBOQS) && defined(HAVE_GNUTLS)
  case secTypePQTLSNone:
    return new CSecurityStack(cc, secTypePQTLSNone,
                              new CSecurityTLS(cc, true, true));
  case secTypePQTLSVnc:
    return new CSecurityStack(cc, secTypePQTLSVnc,
                              new CSecurityTLS(cc, true, true),
                              new CSecurityVncAuth(cc));
  case secTypePQTLSPlain:
    return new CSecurityStack(cc, secTypePQTLSPlain,
                              new CSecurityTLS(cc, true, true),
                              new CSecurityPlain(cc));
  case secTypePQX509None:
    return new CSecurityStack(cc, secTypePQX509None,
                              new CSecurityTLS(cc, false, true));
  case secTypePQX509Vnc:
    return new CSecurityStack(cc, secTypePQX509Vnc,
                              new CSecurityTLS(cc, false, true),
                              new CSecurityVncAuth(cc));
  case secTypePQX509Plain:
    return new CSecurityStack(cc, secTypePQX509Plain,
                              new CSecurityTLS(cc, false, true),
                              new CSecurityPlain(cc));
#endif
  }

bail:
  throw std::invalid_argument("Security type not supported");
}
