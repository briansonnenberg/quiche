// Copyright 2021 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef QUICHE_BALSA_STANDARD_HEADER_MAP_H_
#define QUICHE_BALSA_STANDARD_HEADER_MAP_H_

#include <cstdint>

#include "absl/container/flat_hash_set.h"
#include "absl/strings/string_view.h"
#include "quiche/common/platform/api/quiche_export.h"
#include "quiche/common/quiche_text_utils.h"

namespace quiche {

// Standard HTTP Header IDs mapped to integer indices (0..125).
// First 64 headers (0-63) represent high-frequency standard headers.
enum class StandardHeaderId : uint8_t {
  // Frequently used headers (0..63)
  kHost = 0,
  kContentLength = 1,
  kContentType = 2,
  kTransferEncoding = 3,
  kCookie = 4,
  kSetCookie = 5,
  kAuthorization = 6,
  kAccept = 7,
  kAcceptEncoding = 8,
  kAcceptLanguage = 9,
  kUserAgent = 10,
  kCacheControl = 11,
  kConnection = 12,
  kLocation = 13,
  kServer = 14,
  kDate = 15,
  kEtag = 16,
  kLastModified = 17,
  kIfModifiedSince = 18,
  kIfNoneMatch = 19,
  kOrigin = 20,
  kReferer = 21,
  kUpgrade = 22,
  kVia = 23,
  kWwwAuthenticate = 24,
  kProxyAuthorization = 25,
  kProxyAuthenticate = 26,
  kAge = 27,
  kAllow = 28,
  kContentEncoding = 29,
  kContentLanguage = 30,
  kContentRange = 31,
  kExpires = 32,
  kPragma = 33,
  kRange = 34,
  kVary = 35,
  kWarning = 36,
  kKeepAlive = 37,
  kAcceptCharset = 38,
  kAcceptRanges = 39,
  kAccessControlAllowCredentials = 40,
  kAccessControlAllowHeaders = 41,
  kAccessControlAllowMethods = 42,
  kAccessControlAllowOrigin = 43,
  kAccessControlExposeHeaders = 44,
  kAccessControlMaxAge = 45,
  kAccessControlRequestHeaders = 46,
  kAccessControlRequestMethod = 47,
  kAltSvc = 48,
  kContentDisposition = 49,
  kContentSecurityPolicy = 50,
  kExpect = 51,
  kForwarded = 52,
  kFrom = 53,
  kIfMatch = 54,
  kIfRange = 55,
  kIfUnmodifiedSince = 56,
  kLink = 57,
  kRetryAfter = 58,
  kSecWebsocketAccept = 59,
  kSecWebsocketKey = 60,
  kSecWebsocketProtocol = 61,
  kSecWebsocketVersion = 62,
  kStrictTransportSecurity = 63,

  // Additional standard headers (64..125)
  kAcceptPatch = 64,
  kClearSiteData = 65,
  kContentLocation = 66,
  kCrossOriginEmbedderPolicy = 67,
  kCrossOriginOpenerPolicy = 68,
  kCrossOriginResourcePolicy = 69,
  kDnt = 70,
  kEarlyData = 71,
  kExpectCt = 72,
  kFeaturePolicy = 73,

  // HTTP/2 & HTTP/3 pseudo headers
  kAuthority = 74,
  kMethod = 75,
  kPath = 76,
  kScheme = 77,
  kStatus = 78,
  kProtocol = 79,

  // Additional RFC & fetch headers
  kPermissionsPolicy = 80,
  kProxyStatus = 81,
  kCdnLoop = 82,
  kSecChUa = 83,
  kSecChUaArch = 84,
  kSecChUaBitness = 85,
  kSecChUaFullVersion = 86,
  kSecChUaFullVersionList = 87,
  kSecChUaMobile = 88,
  kSecChUaModel = 89,
  kSecChUaPlatform = 90,
  kSecChUaPlatformVersion = 91,
  kSecFetchDest = 92,
  kSecFetchMode = 93,
  kSecFetchSite = 94,
  kSecFetchUser = 95,
  kSecPurpose = 96,
  kSecWebsocketExtensions = 97,
  kServiceWorker = 98,

  kTe = 99,
  kTrailer = 100,
  kUpgradeInsecureRequests = 101,
  kXContentTypeOptions = 102,
  kXForwardedFor = 103,
  kXForwardedHost = 104,
  kXForwardedProto = 105,
  kXFrameOptions = 106,
  kXRequestedWith = 107,
  kXXssProtection = 108,
  kXRealIp = 109,
  kCdnCacheControl = 110,

  kAcceptPost = 111,
  kAltUsed = 112,
  kPriority = 113,
  kServerTiming = 114,
  kSourceMap = 115,
  kUpgradeInsecureRequests2 = 116,
  kW3cTraceContext = 117,
  kTraceparent = 118,
  kTracestate = 119,
  kBaggage = 120,
  kXCorrelationId = 121,
  kXRequestId = 122,
  kXClientIp = 123,
  kXForwardedPort = 124,
  kXForwardedSsl = 125,

  kInvalid = 255,
};

constexpr uint8_t kNumStandardHeaders = 126;

// Returns the StandardHeaderId enum for a header key string (case-insensitive).
// Returns StandardHeaderId::kInvalid if the key is not a recognized standard header.
QUICHE_EXPORT StandardHeaderId GetStandardHeaderId(absl::string_view key);

// Returns canonical proper-case representation string for a StandardHeaderId.
// Returns empty string_view if ID is invalid.
QUICHE_EXPORT absl::string_view StandardHeaderIdToString(StandardHeaderId id);

// Preserved for backwards compatibility.
using StandardHttpHeaderNameSet =
    absl::flat_hash_set<absl::string_view, StringPieceCaseHash,
                        StringPieceCaseEqual>;

QUICHE_EXPORT const StandardHttpHeaderNameSet& GetStandardHeaderSet();

}  // namespace quiche

#endif  // QUICHE_BALSA_STANDARD_HEADER_MAP_H_
