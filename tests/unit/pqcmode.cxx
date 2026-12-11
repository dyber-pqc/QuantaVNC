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
// The client's PQCMode: SecurityClient::applyPQCMode(), which
// CConnection applies before negotiating the security type.
//
// This test only uses the client side of librfb, like the viewer. It
// must not reference SecurityServer: that would register the server's
// SecurityTypes and PQCMode parameters as well (see
// OneSecurityTypesAndPQCModeParameter).
//

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <string.h>

#include <list>
#include <stdexcept>

#include <gtest/gtest.h>

#include <core/Configuration.h>

#include <rfb/Security.h>
#include <rfb/SecurityClient.h>

namespace {

  class PQCMode : public ::testing::Test {
  protected:
    void TearDown() override
    {
      rfb::SecurityClient::secTypes.setParam(
        rfb::SecurityClient::secTypes.getDefaultStr().c_str());
      rfb::SecurityClient::pqcMode.setParam("preferred");
    }

    // The enabled VeNCrypt and basic types after applying a mode
    void apply(const char* types, const char* mode)
    {
      ASSERT_TRUE(rfb::SecurityClient::secTypes.setParam(types)) << types;
      rfb::SecurityClient security;
      security.applyPQCMode(mode);
      ext = security.GetEnabledExtSecTypes();
      basic = security.GetEnabledSecTypes();
      pqKex = security.pqKexRequired();
    }

    std::list<uint32_t> ext;
    std::list<uint8_t> basic;
    bool pqKex = false;
  };

  std::list<uint32_t> typeList(const char* names)
  {
    std::list<uint32_t> types;
    std::string all = names;
    size_t pos = 0;

    while (pos <= all.size()) {
      size_t end = all.find(',', pos);
      if (end == std::string::npos)
        end = all.size();
      types.push_back(rfb::secTypeNum(all.substr(pos, end - pos).c_str()));
      pos = end + 1;
    }

    return types;
  }

}

TEST_F(PQCMode, OneSecurityTypesAndPQCModeParameter)
{
  // Configuration::set() only sets the first parameter of a name. The
  // viewer used to link SecurityServer (through
  // SecurityServer::isPQCType), which registers a second SecurityTypes
  // and a second PQCMode, so -SecurityTypes and -PQCMode could end up
  // setting the server's copies.
  int secTypesCount = 0, pqcModeCount = 0;

  for (core::VoidParameter* param : *core::Configuration::global()) {
    if (strcasecmp(param->getName(), "SecurityTypes") == 0)
      secTypesCount++;
    if (strcasecmp(param->getName(), "PQCMode") == 0)
      pqcModeCount++;
  }

  EXPECT_EQ(secTypesCount, 1);
  EXPECT_EQ(pqcModeCount, 1);

  EXPECT_EQ(core::Configuration::getParam("PQCMode"),
            &rfb::SecurityClient::pqcMode);
  EXPECT_TRUE(core::Configuration::setParam("PQCMode", "required"));
  EXPECT_STREQ((const char*)rfb::SecurityClient::pqcMode, "required");
}

TEST_F(PQCMode, DefaultIsPreferred)
{
  EXPECT_STREQ(rfb::SecurityClient::pqcMode.getDefaultStr().c_str(),
               "preferred");
}

TEST_F(PQCMode, InvalidModeIsRefused)
{
  rfb::SecurityClient security;
  EXPECT_THROW(security.applyPQCMode("sometimes"), std::invalid_argument);
  EXPECT_THROW(security.applyPQCMode(""), std::invalid_argument);
}

TEST_F(PQCMode, ModeIsCaseInsensitive)
{
  rfb::SecurityClient security;
  EXPECT_NO_THROW(security.applyPQCMode("Required"));
  EXPECT_TRUE(security.pqKexRequired());
}

TEST_F(PQCMode, PreferredChangesNothing)
{
  ASSERT_NO_FATAL_FAILURE(apply("None,VncAuth", "preferred"));
  EXPECT_EQ(ext, typeList("None,VncAuth"));
  EXPECT_FALSE(pqKex);
}

TEST_F(PQCMode, RequiredWithoutPQTypesLeavesNothing)
{
  // Nothing left to negotiate: the connection fails with "No matching
  // security types" instead of falling back
  ASSERT_NO_FATAL_FAILURE(apply("None,VncAuth,Plain", "required"));
  EXPECT_TRUE(ext.empty());
  EXPECT_TRUE(basic.empty());
  EXPECT_TRUE(pqKex);
}

#ifdef HAVE_GNUTLS

TEST_F(PQCMode, RequiredKeepsTLSTypesWithPQKeyExchange)
{
  // The standard TLS and X509 types stay, limited to TLS 1.3 with a
  // hybrid group: that is how a QEMU VNC server with require-pq-kex=on
  // (which offers X509None etc., not QuantaVNC's own types) is reached
  ASSERT_NO_FATAL_FAILURE(apply("None,VncAuth,Plain,TLSVnc,X509None,X509Plain",
                                "required"));
  EXPECT_EQ(ext, typeList("TLSVnc,X509None,X509Plain"));
  EXPECT_TRUE(pqKex);

  // Only VeNCrypt is left of the basic types
  ASSERT_EQ(basic.size(), 1u);
  EXPECT_EQ(basic.front(), rfb::secTypeVeNCrypt);
}

TEST_F(PQCMode, PreferredLeavesTLSTypesClassicalCapable)
{
  ASSERT_NO_FATAL_FAILURE(apply("X509None", "preferred"));
  EXPECT_EQ(ext, typeList("X509None"));
  EXPECT_FALSE(pqKex);
}

TEST_F(PQCMode, OffKeepsTLSTypes)
{
  ASSERT_NO_FATAL_FAILURE(apply("X509None,TLSVnc,VncAuth", "off"));
  EXPECT_EQ(ext, typeList("X509None,TLSVnc,VncAuth"));
  EXPECT_FALSE(pqKex);
}

#endif

#ifdef HAVE_LIBOQS

TEST_F(PQCMode, RequiredKeepsPQTypesInOrder)
{
  ASSERT_NO_FATAL_FAILURE(apply("VncAuth,PQKEMVnc,None,PQKEMNone", "required"));
  EXPECT_EQ(ext, typeList("PQKEMVnc,PQKEMNone"));
}

TEST_F(PQCMode, OffRemovesPQTypesOnly)
{
  ASSERT_NO_FATAL_FAILURE(apply("PQKEMVnc,VncAuth,PQKEMNone,None", "off"));
  EXPECT_EQ(ext, typeList("VncAuth,None"));
  EXPECT_FALSE(pqKex);
}

#ifdef HAVE_GNUTLS

TEST_F(PQCMode, RequiredOnDefaultTypes)
{
  // The default SecurityTypes: every type the build has
  ASSERT_NO_FATAL_FAILURE(apply(
    rfb::SecurityClient::secTypes.getDefaultStr().c_str(), "required"));

  for (uint32_t type : ext) {
    EXPECT_TRUE(rfb::Security::isPQCType(type) ||
                rfb::Security::isTLSType(type))
      << rfb::secTypeName(type);
  }
  EXPECT_EQ(ext, typeList("TLSNone,TLSVnc,TLSPlain,X509None,X509Vnc,X509Plain,"
                          "PQKEMNone,PQKEMVnc,PQKEMPlain,"
                          "PQTLSNone,PQTLSVnc,PQTLSPlain,"
                          "PQX509None,PQX509Vnc,PQX509Plain"));
}

TEST_F(PQCMode, OffOnDefaultTypes)
{
  ASSERT_NO_FATAL_FAILURE(apply(
    rfb::SecurityClient::secTypes.getDefaultStr().c_str(), "off"));

  for (uint32_t type : ext)
    EXPECT_FALSE(rfb::Security::isPQCType(type)) << rfb::secTypeName(type);
}

#endif // HAVE_GNUTLS

#endif // HAVE_LIBOQS

TEST(PQCTypes, Classification)
{
  EXPECT_TRUE(rfb::Security::isPQCType(rfb::secTypePQKEMNone));
  EXPECT_TRUE(rfb::Security::isPQCType(rfb::secTypePQKEMPlain));
  EXPECT_TRUE(rfb::Security::isPQCType(rfb::secTypePQTLSNone));
  EXPECT_TRUE(rfb::Security::isPQCType(rfb::secTypePQX509Plain));
  EXPECT_FALSE(rfb::Security::isPQCType(rfb::secTypeX509None));
  EXPECT_FALSE(rfb::Security::isPQCType(rfb::secTypeVncAuth));

  EXPECT_TRUE(rfb::Security::isTLSType(rfb::secTypeTLSNone));
  EXPECT_TRUE(rfb::Security::isTLSType(rfb::secTypeX509Plain));
  EXPECT_FALSE(rfb::Security::isTLSType(rfb::secTypePlain));
  EXPECT_FALSE(rfb::Security::isTLSType(rfb::secTypePQX509None));
  EXPECT_FALSE(rfb::Security::isTLSType(rfb::secTypeVeNCrypt));
}
