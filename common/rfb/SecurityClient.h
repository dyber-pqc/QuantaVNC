/* Copyright (C) 2002-2005 RealVNC Ltd.  All Rights Reserved.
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
// secTypes.h - constants for the various security types.
//

#ifndef __RFB_SECURITYCLIENT_H__
#define __RFB_SECURITYCLIENT_H__

#include <rfb/Security.h>

namespace rfb {

  class CConnection;
  class CSecurity;

  class SecurityClient : public Security {
  public:
    /* Takes the enabled types from SecurityTypes. CConnection then
     * filters them with applyPQCMode(pqcMode) before negotiating. */
    SecurityClient(void) : Security(secTypes), pqKexRequired_(false) {}

    /* Create client side CSecurity class instance */
    CSecurity* GetCSecurity(CConnection* cc, uint32_t secType);

    const std::list<uint32_t> GetEnabledExtSecTypes(void);

    /* Filter the enabled types by a PQCMode value:
     * - "preferred": no change; the server's order decides.
     * - "required": only post-quantum key exchange. The PQ types, and
     *   the standard TLS and X509 types restricted to TLS 1.3 with a
     *   hybrid ML-KEM group (pqKexRequired()). Everything else
     *   (None, VncAuth, Plain, RA2*, DH, MSLogonII) is disabled.
     * - "off": the PQ types are disabled.
     * Throws std::invalid_argument for any other value. */
    void applyPQCMode(const char* mode);

    /* Whether the TLS and X509 types must use post-quantum key exchange
     * (PQCMode=required) */
    bool pqKexRequired() const { return pqKexRequired_; }

    static core::EnumListParameter secTypes;
    static core::StringParameter pqcMode;

  private:
    bool pqKexRequired_;
  };

}

#endif
