// Copyright 2021 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/balsa/standard_header_map.h"

#include <array>
#include <cstdint>

#include "absl/container/flat_hash_map.h"
#include "absl/container/flat_hash_set.h"
#include "absl/strings/string_view.h"
#include "quiche/common/quiche_text_utils.h"

namespace quiche {

namespace {

struct HeaderInfo {
  absl::string_view name;
  StandardHeaderId id;
};

constexpr std::array<HeaderInfo, kNumStandardHeaders> kStandardHeaders = {{
    {"host", StandardHeaderId::kHost},
    {"content-length", StandardHeaderId::kContentLength},
    {"content-type", StandardHeaderId::kContentType},
    {"transfer-encoding", StandardHeaderId::kTransferEncoding},
    {"cookie", StandardHeaderId::kCookie},
    {"set-cookie", StandardHeaderId::kSetCookie},
    {"authorization", StandardHeaderId::kAuthorization},
    {"accept", StandardHeaderId::kAccept},
    {"accept-encoding", StandardHeaderId::kAcceptEncoding},
    {"accept-language", StandardHeaderId::kAcceptLanguage},
    {"user-agent", StandardHeaderId::kUserAgent},
    {"cache-control", StandardHeaderId::kCacheControl},
    {"connection", StandardHeaderId::kConnection},
    {"location", StandardHeaderId::kLocation},
    {"server", StandardHeaderId::kServer},
    {"date", StandardHeaderId::kDate},
    {"etag", StandardHeaderId::kEtag},
    {"last-modified", StandardHeaderId::kLastModified},
    {"if-modified-since", StandardHeaderId::kIfModifiedSince},
    {"if-none-match", StandardHeaderId::kIfNoneMatch},
    {"origin", StandardHeaderId::kOrigin},
    {"referer", StandardHeaderId::kReferer},
    {"upgrade", StandardHeaderId::kUpgrade},
    {"via", StandardHeaderId::kVia},
    {"www-authenticate", StandardHeaderId::kWwwAuthenticate},
    {"proxy-authorization", StandardHeaderId::kProxyAuthorization},
    {"proxy-authenticate", StandardHeaderId::kProxyAuthenticate},
    {"age", StandardHeaderId::kAge},
    {"allow", StandardHeaderId::kAllow},
    {"content-encoding", StandardHeaderId::kContentEncoding},
    {"content-language", StandardHeaderId::kContentLanguage},
    {"content-range", StandardHeaderId::kContentRange},
    {"expires", StandardHeaderId::kExpires},
    {"pragma", StandardHeaderId::kPragma},
    {"range", StandardHeaderId::kRange},
    {"vary", StandardHeaderId::kVary},
    {"warning", StandardHeaderId::kWarning},
    {"keep-alive", StandardHeaderId::kKeepAlive},
    {"accept-charset", StandardHeaderId::kAcceptCharset},
    {"accept-ranges", StandardHeaderId::kAcceptRanges},
    {"access-control-allow-credentials", StandardHeaderId::kAccessControlAllowCredentials},
    {"access-control-allow-headers", StandardHeaderId::kAccessControlAllowHeaders},
    {"access-control-allow-methods", StandardHeaderId::kAccessControlAllowMethods},
    {"access-control-allow-origin", StandardHeaderId::kAccessControlAllowOrigin},
    {"access-control-expose-headers", StandardHeaderId::kAccessControlExposeHeaders},
    {"access-control-max-age", StandardHeaderId::kAccessControlMaxAge},
    {"access-control-request-headers", StandardHeaderId::kAccessControlRequestHeaders},
    {"access-control-request-method", StandardHeaderId::kAccessControlRequestMethod},
    {"alt-svc", StandardHeaderId::kAltSvc},
    {"content-disposition", StandardHeaderId::kContentDisposition},
    {"content-security-policy", StandardHeaderId::kContentSecurityPolicy},
    {"expect", StandardHeaderId::kExpect},
    {"forwarded", StandardHeaderId::kForwarded},
    {"from", StandardHeaderId::kFrom},
    {"if-match", StandardHeaderId::kIfMatch},
    {"if-range", StandardHeaderId::kIfRange},
    {"if-unmodified-since", StandardHeaderId::kIfUnmodifiedSince},
    {"link", StandardHeaderId::kLink},
    {"retry-after", StandardHeaderId::kRetryAfter},
    {"sec-websocket-accept", StandardHeaderId::kSecWebsocketAccept},
    {"sec-websocket-key", StandardHeaderId::kSecWebsocketKey},
    {"sec-websocket-protocol", StandardHeaderId::kSecWebsocketProtocol},
    {"sec-websocket-version", StandardHeaderId::kSecWebsocketVersion},
    {"strict-transport-security", StandardHeaderId::kStrictTransportSecurity},
    {"accept-patch", StandardHeaderId::kAcceptPatch},
    {"clear-site-data", StandardHeaderId::kClearSiteData},
    {"content-location", StandardHeaderId::kContentLocation},
    {"cross-origin-embedder-policy", StandardHeaderId::kCrossOriginEmbedderPolicy},
    {"cross-origin-opener-policy", StandardHeaderId::kCrossOriginOpenerPolicy},
    {"cross-origin-resource-policy", StandardHeaderId::kCrossOriginResourcePolicy},
    {"dnt", StandardHeaderId::kDnt},
    {"early-data", StandardHeaderId::kEarlyData},
    {"expect-ct", StandardHeaderId::kExpectCt},
    {"feature-policy", StandardHeaderId::kFeaturePolicy},
    {":authority", StandardHeaderId::kAuthority},
    {":method", StandardHeaderId::kMethod},
    {":path", StandardHeaderId::kPath},
    {":scheme", StandardHeaderId::kScheme},
    {":status", StandardHeaderId::kStatus},
    {":protocol", StandardHeaderId::kProtocol},
    {"permissions-policy", StandardHeaderId::kPermissionsPolicy},
    {"proxy-status", StandardHeaderId::kProxyStatus},
    {"cdn-loop", StandardHeaderId::kCdnLoop},
    {"sec-ch-ua", StandardHeaderId::kSecChUa},
    {"sec-ch-ua-arch", StandardHeaderId::kSecChUaArch},
    {"sec-ch-ua-bitness", StandardHeaderId::kSecChUaBitness},
    {"sec-ch-ua-full-version", StandardHeaderId::kSecChUaFullVersion},
    {"sec-ch-ua-full-version-list", StandardHeaderId::kSecChUaFullVersionList},
    {"sec-ch-ua-mobile", StandardHeaderId::kSecChUaMobile},
    {"sec-ch-ua-model", StandardHeaderId::kSecChUaModel},
    {"sec-ch-ua-platform", StandardHeaderId::kSecChUaPlatform},
    {"sec-ch-ua-platform-version", StandardHeaderId::kSecChUaPlatformVersion},
    {"sec-fetch-dest", StandardHeaderId::kSecFetchDest},
    {"sec-fetch-mode", StandardHeaderId::kSecFetchMode},
    {"sec-fetch-site", StandardHeaderId::kSecFetchSite},
    {"sec-fetch-user", StandardHeaderId::kSecFetchUser},
    {"sec-purpose", StandardHeaderId::kSecPurpose},
    {"sec-websocket-extensions", StandardHeaderId::kSecWebsocketExtensions},
    {"service-worker", StandardHeaderId::kServiceWorker},
    {"te", StandardHeaderId::kTe},
    {"trailer", StandardHeaderId::kTrailer},
    {"upgrade-insecure-requests", StandardHeaderId::kUpgradeInsecureRequests},
    {"x-content-type-options", StandardHeaderId::kXContentTypeOptions},
    {"x-forwarded-for", StandardHeaderId::kXForwardedFor},
    {"x-forwarded-host", StandardHeaderId::kXForwardedHost},
    {"x-forwarded-proto", StandardHeaderId::kXForwardedProto},
    {"x-frame-options", StandardHeaderId::kXFrameOptions},
    {"x-requested-with", StandardHeaderId::kXRequestedWith},
    {"x-xss-protection", StandardHeaderId::kXXssProtection},
    {"x-real-ip", StandardHeaderId::kXRealIp},
    {"cdn-cache-control", StandardHeaderId::kCdnCacheControl},
    {"accept-post", StandardHeaderId::kAcceptPost},
    {"alt-used", StandardHeaderId::kAltUsed},
    {"priority", StandardHeaderId::kPriority},
    {"server-timing", StandardHeaderId::kServerTiming},
    {"sourcemap", StandardHeaderId::kSourceMap},
    {"upgrade-insecure-requests", StandardHeaderId::kUpgradeInsecureRequests2},
    {"w3c-trace-context", StandardHeaderId::kW3cTraceContext},
    {"traceparent", StandardHeaderId::kTraceparent},
    {"tracestate", StandardHeaderId::kTracestate},
    {"baggage", StandardHeaderId::kBaggage},
    {"x-correlation-id", StandardHeaderId::kXCorrelationId},
    {"x-request-id", StandardHeaderId::kXRequestId},
    {"x-client-ip", StandardHeaderId::kXClientIp},
    {"x-forwarded-port", StandardHeaderId::kXForwardedPort},
    {"x-forwarded-ssl", StandardHeaderId::kXForwardedSsl},
}};

constexpr std::array<absl::string_view, kNumStandardHeaders> kProperCaseNames = {{
    "Host",
    "Content-Length",
    "Content-Type",
    "Transfer-Encoding",
    "Cookie",
    "Set-Cookie",
    "Authorization",
    "Accept",
    "Accept-Encoding",
    "Accept-Language",
    "User-Agent",
    "Cache-Control",
    "Connection",
    "Location",
    "Server",
    "Date",
    "ETag",
    "Last-Modified",
    "If-Modified-Since",
    "If-None-Match",
    "Origin",
    "Referer",
    "Upgrade",
    "Via",
    "WWW-Authenticate",
    "Proxy-Authorization",
    "Proxy-Authenticate",
    "Age",
    "Allow",
    "Content-Encoding",
    "Content-Language",
    "Content-Range",
    "Expires",
    "Pragma",
    "Range",
    "Vary",
    "Warning",
    "Keep-Alive",
    "Accept-Charset",
    "Accept-Ranges",
    "Access-Control-Allow-Credentials",
    "Access-Control-Allow-Headers",
    "Access-Control-Allow-Methods",
    "Access-Control-Allow-Origin",
    "Access-Control-Expose-Headers",
    "Access-Control-Max-Age",
    "Access-Control-Request-Headers",
    "Access-Control-Request-Method",
    "Alt-Svc",
    "Content-Disposition",
    "Content-Security-Policy",
    "Expect",
    "Forwarded",
    "From",
    "If-Match",
    "If-Range",
    "If-Unmodified-Since",
    "Link",
    "Retry-After",
    "Sec-WebSocket-Accept",
    "Sec-WebSocket-Key",
    "Sec-WebSocket-Protocol",
    "Sec-WebSocket-Version",
    "Strict-Transport-Security",
    "Accept-Patch",
    "Clear-Site-Data",
    "Content-Location",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "DNT",
    "Early-Data",
    "Expect-CT",
    "Feature-Policy",
    ":authority",
    ":method",
    ":path",
    ":scheme",
    ":status",
    ":protocol",
    "Permissions-Policy",
    "Proxy-Status",
    "CDN-Loop",
    "Sec-CH-UA",
    "Sec-CH-UA-Arch",
    "Sec-CH-UA-Bitness",
    "Sec-CH-UA-Full-Version",
    "Sec-CH-UA-Full-Version-List",
    "Sec-CH-UA-Mobile",
    "Sec-CH-UA-Model",
    "Sec-CH-UA-Platform",
    "Sec-CH-UA-Platform-Version",
    "Sec-Fetch-Dest",
    "Sec-Fetch-Mode",
    "Sec-Fetch-Site",
    "Sec-Fetch-User",
    "Sec-Purpose",
    "Sec-WebSocket-Extensions",
    "Service-Worker",
    "TE",
    "Trailer",
    "Upgrade-Insecure-Requests",
    "X-Content-Type-Options",
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "X-Frame-Options",
    "X-Requested-With",
    "X-XSS-Protection",
    "X-Real-IP",
    "CDN-Cache-Control",
    "Accept-Post",
    "Alt-Used",
    "Priority",
    "Server-Timing",
    "SourceMap",
    "Upgrade-Insecure-Requests",
    "W3C-Trace-Context",
    "traceparent",
    "tracestate",
    "baggage",
    "X-Correlation-ID",
    "X-Request-ID",
    "X-Client-IP",
    "X-Forwarded-Port",
    "X-Forwarded-SSL",
}};

using HeaderIdMap = absl::flat_hash_map<absl::string_view, StandardHeaderId,
                                        StringPieceCaseHash, StringPieceCaseEqual>;

const HeaderIdMap& GetHeaderIdMap() {
  static const HeaderIdMap* const map = []() {
    auto* m = new HeaderIdMap();
    for (const auto& info : kStandardHeaders) {
      m->insert({info.name, info.id});
    }
    return m;
  }();
  return *map;
}

}  // namespace

StandardHeaderId GetStandardHeaderId(absl::string_view key) {
  const auto& map = GetHeaderIdMap();
  auto it = map.find(key);
  if (it != map.end()) {
    return it->second;
  }
  return StandardHeaderId::kInvalid;
}

absl::string_view StandardHeaderIdToString(StandardHeaderId id) {
  auto index = static_cast<uint8_t>(id);
  if (index < kNumStandardHeaders) {
    return kProperCaseNames[index];
  }
  return "";
}

const StandardHttpHeaderNameSet& GetStandardHeaderSet() {
  static const StandardHttpHeaderNameSet* const header_map = []() {
    auto* set = new StandardHttpHeaderNameSet();
    for (const auto& info : kStandardHeaders) {
      set->insert(info.name);
    }
    return set;
  }();
  return *header_map;
}

}  // namespace quiche
