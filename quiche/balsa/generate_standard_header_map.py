#!/usr/bin/env python3
# Copyright 2026 The Chromium Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Generates standard_header_map.h and standard_header_map.cc with pure nested switch lookup.

This script acts as the master generator for standard HTTP header mapping in Balsa.
It produces:
1. StandardHeaderId: An 8-bit enum (0..141) representing all standard HTTP headers.
2. StandardHeaderBitmap: A 192-bit (3 uint64_t words) bitfield for O(1) property checks.
3. SwarHeaderLookup: A pure multi-level switch decision tree (zero if statements)
   that uses constexpr Make64Lower / MakeNLower string literals for O(1) jump table dispatch.
4. kStandardHeaders: A static array of string views mapping enum IDs to canonical proper-case names.
"""

import os

# Master list of standard HTTP headers for Commit 2 (142 headers).
headers = [
    ("kAccept", "Accept", True, "RFC 9110"),
    ("kAcceptCh", "Accept-CH", False, "W3C Client Hints"),
    ("kAcceptChLifetime", "Accept-CH-Lifetime", False, "W3C Client Hints"),
    ("kAcceptCharset", "Accept-Charset", True, "RFC 9110"),
    ("kAcceptEncoding", "Accept-Encoding", True, "RFC 9110"),
    ("kAcceptLanguage", "Accept-Language", True, "RFC 9110"),
    ("kAcceptRanges", "Accept-Ranges", True, "RFC 9110"),
    ("kAccessControlAllowCredentials", "Access-Control-Allow-Credentials", False, "W3C CORS"),
    ("kAccessControlAllowHeaders", "Access-Control-Allow-Headers", True, "W3C CORS"),
    ("kAccessControlAllowMethods", "Access-Control-Allow-Methods", True, "W3C CORS"),
    ("kAccessControlAllowOrigin", "Access-Control-Allow-Origin", False, "W3C CORS"),
    ("kAccessControlExposeHeaders", "Access-Control-Expose-Headers", True, "W3C CORS"),
    ("kAccessControlMaxAge", "Access-Control-Max-Age", False, "W3C CORS"),
    ("kAccessControlRequestHeaders", "Access-Control-Request-Headers", True, "W3C CORS"),
    ("kAccessControlRequestMethod", "Access-Control-Request-Method", False, "W3C CORS"),
    ("kAge", "Age", False, "RFC 9111"),
    ("kAllow", "Allow", True, "RFC 9110"),
    ("kAltSvc", "Alt-Svc", True, "RFC 7838"),
    ("kAuthorization", "Authorization", False, "RFC 9110"),
    ("kCacheControl", "Cache-Control", True, "RFC 9111"),
    ("kCdnCacheControl", "CDN-Cache-Control", True, "RFC 9213"),
    ("kCdnLoop", "CDN-Loop", False, "RFC 8586"),
    ("kClearSiteData", "Clear-Site-Data", True, "W3C Clear Site Data"),
    ("kConnection", "Connection", True, "RFC 9110"),
    ("kContentDisposition", "Content-Disposition", False, "RFC 6266"),
    ("kContentEncoding", "Content-Encoding", True, "RFC 9110"),
    ("kContentLanguage", "Content-Language", True, "RFC 9110"),
    ("kContentLength", "Content-Length", False, "RFC 9110"),
    ("kContentLocation", "Content-Location", False, "RFC 9110"),
    ("kContentMd5", "Content-MD5", False, "RFC 2616"),
    ("kContentRange", "Content-Range", False, "RFC 9110"),
    ("kContentSecurityPolicy", "Content-Security-Policy", False, "W3C CSP"),
    ("kContentSecurityPolicyReportOnly", "Content-Security-Policy-Report-Only", False, "W3C CSP"),
    ("kContentType", "Content-Type", False, "RFC 9110"),
    ("kCookie", "Cookie", False, "RFC 6265"),
    ("kCookie2", "Cookie2", False, "RFC 2965"),
    ("kCrossOriginEmbedderPolicy", "Cross-Origin-Embedder-Policy", False, "W3C COEP"),
    ("kCrossOriginOpenerPolicy", "Cross-Origin-Opener-Policy", False, "W3C COOP"),
    ("kCrossOriginResourcePolicy", "Cross-Origin-Resource-Policy", False, "W3C CORP"),
    ("kDate", "Date", False, "RFC 9110"),
    ("kDav", "DAV", False, "RFC 4918"),
    ("kDepth", "Depth", False, "RFC 4918"),
    ("kDestination", "Destination", False, "RFC 4918"),
    ("kDnt", "DNT", False, "W3C DNT"),
    ("kDpr", "DPR", False, "W3C Client Hints"),
    ("kEarlyData", "Early-Data", False, "RFC 8470"),
    ("kEtag", "ETag", False, "RFC 9110"),
    ("kExpect", "Expect", True, "RFC 9110"),
    ("kExpires", "Expires", False, "RFC 9111"),
    ("kFollowOnlyWhenPrerenderShown", "Follow-Only-When-Prerender-Shown", False, "Chrome's internal prefetch engine"),
    ("kForwarded", "Forwarded", False, "RFC 7239"),
    ("kFrom", "From", False, "RFC 9110"),
    ("kHost", "Host", False, "RFC 9110"),
    ("kHttp2Settings", "HTTP2-Settings", False, "RFC 7540"),
    ("kIf", "If", False, "RFC 4918"),
    ("kIfMatch", "If-Match", True, "RFC 9110"),
    ("kIfModifiedSince", "If-Modified-Since", False, "RFC 9110"),
    ("kIfNoneMatch", "If-None-Match", True, "RFC 9110"),
    ("kIfRange", "If-Range", False, "RFC 9110"),
    ("kIfUnmodifiedSince", "If-Unmodified-Since", False, "RFC 9110"),
    ("kKeepAlive", "Keep-Alive", False, "RFC 2068"),
    ("kLabel", "Label", False, "RFC 3253"),
    ("kLastModified", "Last-Modified", False, "RFC 9110"),
    ("kLink", "Link", True, "RFC 8288"),
    ("kLocation", "Location", False, "RFC 9110"),
    ("kLockToken", "Lock-Token", False, "RFC 4918"),
    ("kMaxForwards", "Max-Forwards", False, "RFC 9110"),
    ("kMsAuthorVia", "MS-Author-Via", False, "Microsoft spec"),
    ("kOrigin", "Origin", False, "RFC 6454"),
    ("kOverwrite", "Overwrite", False, "RFC 4918"),
    ("kP3p", "P3P", False, "W3C P3P"),
    ("kPermissionsPolicy", "Permissions-Policy", True, "W3C Permissions Policy"),
    ("kPingFrom", "Ping-From", False, "W3C spec"),
    ("kPingTo", "Ping-To", False, "W3C spec"),
    ("kPragma", "Pragma", True, "RFC 9111"),
    ("kPriority", "Priority", False, "RFC 9218"),
    ("kProxyAuthenticate", "Proxy-Authenticate", True, "RFC 9110"),
    ("kProxyAuthorization", "Proxy-Authorization", False, "RFC 9110"),
    ("kProxyConnection", "Proxy-Connection", True, "De facto standard"),
    ("kPublicKeyPins", "Public-Key-Pins", False, "RFC 7469"),
    ("kPublicKeyPinsReportOnly", "Public-Key-Pins-Report-Only", False, "RFC 7469"),
    ("kRange", "Range", False, "RFC 9110"),
    ("kReferer", "Referer", False, "RFC 9110"),
    ("kReferrerPolicy", "Referrer-Policy", False, "W3C spec"),
    ("kRefresh", "Refresh", False, "Netscape spec"),
    ("kReportTo", "Report-To", False, "W3C spec"),
    ("kRetryAfter", "Retry-After", False, "RFC 9110"),
    ("kSecChUa", "Sec-CH-UA", True, "W3C Client Hints"),
    ("kSecChUaMobile", "Sec-CH-UA-Mobile", False, "W3C Client Hints"),
    ("kSecChUaPlatform", "Sec-CH-UA-Platform", False, "W3C Client Hints"),
    ("kSecFetchDest", "Sec-Fetch-Dest", False, "W3C Fetch Metadata"),
    ("kSecFetchMode", "Sec-Fetch-Mode", False, "W3C Fetch Metadata"),
    ("kSecFetchSite", "Sec-Fetch-Site", False, "W3C Fetch Metadata"),
    ("kSecFetchUser", "Sec-Fetch-User", False, "W3C Fetch Metadata"),
    ("kSecMetadata", "Sec-Metadata", False, "W3C Fetch Metadata"),
    ("kSecProvidedTokenBindingId", "Sec-Provided-Token-Binding-ID", False, "Token Binding spec"),
    ("kSecReferredTokenBindingId", "Sec-Referred-Token-Binding-ID", False, "Token Binding spec"),
    ("kSecTokenBinding", "Sec-Token-Binding", False, "Token Binding spec"),
    ("kSecWebsocketAccept", "Sec-WebSocket-Accept", False, "RFC 6455"),
    ("kSecWebsocketExtensions", "Sec-WebSocket-Extensions", True, "RFC 6455"),
    ("kSecWebsocketKey", "Sec-WebSocket-Key", False, "RFC 6455"),
    ("kSecWebsocketProtocol", "Sec-WebSocket-Protocol", False, "RFC 6455"),
    ("kSecWebsocketVersion", "Sec-WebSocket-Version", False, "RFC 6455"),
    ("kServer", "Server", False, "RFC 9110"),
    ("kServerTiming", "Server-Timing", False, "W3C Server Timing"),
    ("kServiceWorker", "Service-Worker", False, "W3C Service Worker"),
    ("kServiceWorkerAllowed", "Service-Worker-Allowed", False, "W3C Service Worker"),
    ("kServiceWorkerNavigationPreload", "Service-Worker-Navigation-Preload", False, "W3C Service Worker"),
    ("kSetCookie", "Set-Cookie", True, "RFC 6265"),
    ("kSetCookie2", "Set-Cookie2", False, "RFC 2965"),
    ("kSourcemap", "SourceMap", False, "SourceMap spec"),
    ("kStatusUri", "Status-URI", False, "RFC 2518"),
    ("kStrictTransportSecurity", "Strict-Transport-Security", False, "RFC 6797"),
    ("kSurrogateControl", "Surrogate-Control", True, "W3C Edge Architecture"),
    ("kTe", "TE", True, "RFC 9110"),
    ("kTimeout", "Timeout", False, "RFC 4918"),
    ("kTimingAllowOrigin", "Timing-Allow-Origin", False, "W3C Resource Timing"),
    ("kTk", "Tk", False, "W3C Tracking Preference"),
    ("kTrailer", "Trailer", True, "RFC 9110"),
    ("kTrailers", "Trailers", False, "De facto typo of Trailer"),
    ("kTransferEncoding", "Transfer-Encoding", True, "RFC 9110"),
    ("kUpgrade", "Upgrade", True, "RFC 9110"),
    ("kUpgradeInsecureRequests", "Upgrade-Insecure-Requests", False, "W3C spec"),
    ("kUserAgent", "User-Agent", False, "RFC 9110"),
    ("kVary", "Vary", True, "RFC 9110"),
    ("kVia", "Via", True, "RFC 9110"),
    ("kWarning", "Warning", True, "RFC 9111"),
    ("kWwwAuthenticate", "WWW-Authenticate", True, "RFC 9110"),
    ("kXContentSecurityPolicy", "X-Content-Security-Policy", False, "De facto CSP"),
    ("kXContentSecurityPolicyReportOnly", "X-Content-Security-Policy-Report-Only", False, "De facto CSP"),
    ("kXContentTypeOptions", "X-Content-Type-Options", False, "W3C spec"),
    ("kXDeviceUserAgent", "X-Device-User-Agent", False, "De facto mobile UA"),
    ("kXForwardedFor", "X-Forwarded-For", True, "De facto proxy client IP"),
    ("kXForwardedHost", "X-Forwarded-Host", False, "De facto proxy host"),
    ("kXForwardedProto", "X-Forwarded-Proto", False, "De facto proxy protocol"),
    ("kXGoogleCacheControl", "X-Google-Cache-Control", True, "Google Cache-Control extension"),
    ("kXOperaMiniPhoneUa", "X-OperaMini-Phone-UA", False, "De facto mobile UA"),
    ("kXRealIp", "X-Real-IP", False, "De facto proxy IP"),
    ("kXUcbrowserDeviceUa", "X-UCBrowser-Device-UA", False, "De facto mobile UA"),
    ("kXUcbrowserUa", "X-UCBrowser-UA", False, "De facto mobile UA"),
    ("kXWebkitCsp", "X-WebKit-CSP", False, "De facto CSP"),
    ("kXWebkitCspReportOnly", "X-WebKit-CSP-Report-Only", False, "De facto CSP"),
]

# Alphabetically sorted header enum IDs
sorted_headers = sorted(headers, key=lambda x: x[1].lower())

def generate_swar_exact_length(group, length):
    """Generates pure nested switch lookup statements with zero if statements."""
    lines = []
    ind = "      "

    if length <= 8:
        lines.append(f"{ind}const uint64_t w0 = LoadNLower(key.data(), {length});")
        lines.append(f"{ind}switch (w0) {{")
        for enum_name, name in group:
            lines.append(f'{ind}  case MakeNLower("{name.lower()}", {length}): return StandardHeaderId::{enum_name};')
        lines.append(f"{ind}}}")
        lines.append(f"{ind}break;")
        return lines

    # For length > 8: Group by 8-byte chunks at offset 0
    g64 = {}
    for enum_name, name in group:
        p8 = name[:8].lower()
        if p8 not in g64:
            g64[p8] = []
        g64[p8].append((enum_name, name))

    lines.append(f"{ind}const uint64_t w0 = Load64Lower(key.data() + 0);")
    lines.append(f"{ind}switch (w0) {{")

    for p8_str, sub_group in g64.items():
        lines.append(f'{ind}  case Make64Lower("{p8_str}"): {{')
        rem_len = length - 8

        if rem_len <= 8:
            lines.append(f'{ind}    const uint64_t w1 = LoadNLower(key.data() + 8, {rem_len});')
            lines.append(f'{ind}    switch (w1) {{')
            for enum_name, name in sub_group:
                tail_str = name[8:].lower()
                lines.append(f'{ind}      case MakeNLower("{tail_str}", {rem_len}): return StandardHeaderId::{enum_name};')
            lines.append(f'{ind}    }}')

        else: # rem_len > 8 (e.g. headers of length > 16)
            sub_g64 = {}
            for enum_name, name in sub_group:
                p16 = name[8:16].lower()
                if p16 not in sub_g64:
                    sub_g64[p16] = []
                sub_g64[p16].append((enum_name, name))

            lines.append(f'{ind}    const uint64_t w1 = Load64Lower(key.data() + 8);')
            lines.append(f'{ind}    switch (w1) {{')
            for p16_str, sub_sub_group in sub_g64.items():
                lines.append(f'{ind}      case Make64Lower("{p16_str}"): {{')
                rem_len2 = length - 16
                lines.append(f'{ind}        const uint64_t w2 = LoadNLower(key.data() + 16, {rem_len2});')
                lines.append(f'{ind}        switch (w2) {{')
                for enum_name, name in sub_sub_group:
                    tail_str2 = name[16:].lower()
                    lines.append(f'{ind}          case MakeNLower("{tail_str2}", {rem_len2}): return StandardHeaderId::{enum_name};')
                lines.append(f'{ind}        }}')
                lines.append(f'{ind}        break;')
                lines.append(f'{ind}      }}')
            lines.append(f'{ind}    }}')

        lines.append(f'{ind}    break;')
        lines.append(f'{ind}  }}')

    lines.append(f"{ind}}}")
    lines.append(f"{ind}break;")

    return lines

def build_pure_size_first_swar_inline_function():
    """Builds SwarHeaderLookup function with pure nested switch decision tree (zero if statements)."""
    lines = []
    lines.append("namespace {")
    lines.append("")
    lines.append("// Load64Lower loads a full 8-byte (64-bit) word from unaligned memory")
    lines.append("// and applies the bitwise ASCII lowercasing mask (0x20 bit across all 8 bytes).")
    lines.append("inline uint64_t Load64Lower(const char* p) {")
    lines.append("  uint64_t v;")
    lines.append("  std::memcpy(&v, p, 8);")
    lines.append("  return v | 0x2020202020202020ULL;")
    lines.append("}")
    lines.append("")
    lines.append("// LoadNLower safely loads exactly N bytes (1 <= N < 8) via memcpy into a 64-bit word")
    lines.append("// without out-of-bounds reads, and applies the bitwise ASCII lowercasing mask.")
    lines.append("inline uint64_t LoadNLower(const char* p, size_t n) {")
    lines.append("  uint64_t v = 0;")
    lines.append("  std::memcpy(&v, p, n);")
    lines.append("  return v | 0x2020202020202020ULL;")
    lines.append("}")
    lines.append("")
    lines.append("// Compile-time ASCII lowercasing helper for char literals.")
    lines.append("constexpr uint8_t ToLower(char c) {")
    lines.append("  return (c >= 'A' && c <= 'Z') ? (c | 0x20) : c;")
    lines.append("}")
    lines.append("")
    lines.append("// Converts up to 8 characters of a string literal to a lowercased 64-bit uint64_t at compile time.")
    lines.append("constexpr uint64_t Make64Lower(const char* s) {")
    lines.append("  uint64_t v = 0;")
    lines.append("  for (size_t i = 0; i < 8 && s[i] != '\\0'; ++i) {")
    lines.append("    v |= (static_cast<uint64_t>(ToLower(s[i])) << (i * 8));")
    lines.append("  }")
    lines.append("  return v | 0x2020202020202020ULL;")
    lines.append("}")
    lines.append("")
    lines.append("// Converts N characters of a string literal to a lowercased 64-bit uint64_t at compile time.")
    lines.append("constexpr uint64_t MakeNLower(const char* s, size_t n) {")
    lines.append("  uint64_t v = 0;")
    lines.append("  for (size_t i = 0; i < 8 && i < n && s[i] != '\\0'; ++i) {")
    lines.append("    v |= (static_cast<uint64_t>(ToLower(s[i])) << (i * 8));")
    lines.append("  }")
    lines.append("  return v | 0x2020202020202020ULL;")
    lines.append("}")
    lines.append("")
    lines.append("// SwarHeaderLookup performs zero-allocation case-insensitive header lookup.")
    lines.append("inline StandardHeaderId SwarHeaderLookup(absl::string_view key) {")
    lines.append("  switch (key.size()) {")

    by_length = {}
    for enum_name, name, is_mv, ref in sorted_headers:
        l = len(name)
        if l not in by_length:
            by_length[l] = []
        by_length[l].append((enum_name, name))

    for length in sorted(by_length.keys()):
        group = by_length[length]
        lines.append(f"    case {length}: {{")
        case_lines = generate_swar_exact_length(group, length)
        lines.extend(case_lines)
        lines.append("    }")

    lines.append("  }")
    lines.append("  return StandardHeaderId::kInvalid;")
    lines.append("}")
    lines.append("")
    lines.append("}  // namespace")
    return "\n".join(lines)

def build_header_h(has_third_party_prefix):
    """Builds standard_header_map.h header file content."""
    prefix = "third_party/" if has_third_party_prefix else ""
    lines = []
    lines.append("// Copyright 2026 The Chromium Authors. All rights reserved.")
    lines.append("// Use of this source code is governed by a BSD-style license that can be")
    lines.append("// found in the LICENSE file.")
    lines.append("")
    lines.append("// THIS FILE IS AUTOMATICALLY GENERATED. DO NOT EDIT DIRECTLY.")
    lines.append(f"// To make changes, update and run {prefix}quiche/balsa/generate_standard_header_map.py")
    lines.append("")
    lines.append("#ifndef QUICHE_BALSA_STANDARD_HEADER_MAP_H_")
    lines.append("#define QUICHE_BALSA_STANDARD_HEADER_MAP_H_")
    lines.append("")
    lines.append("#include <array>")
    lines.append("#include <cstddef>")
    lines.append("#include <cstdint>")
    lines.append("#include <initializer_list>")
    lines.append("")
    lines.append(f'#include "{prefix}absl/strings/string_view.h"')
    lines.append(f'#include "{prefix}quiche/common/platform/api/quiche_export.h"')
    lines.append("")
    lines.append("namespace quiche {")
    lines.append("")
    lines.append("// Alphabetically sorted header enum IDs")
    lines.append("enum class StandardHeaderId : uint8_t {")
    for idx, (enum_name, name, is_mv, ref) in enumerate(sorted_headers):
        if idx == 0:
            lines.append(f"  {enum_name} = 0,  // {name} ({ref})")
        else:
            lines.append(f"  {enum_name} = {idx},  // {name} ({ref})")
    lines.append("  kInvalid = 255")
    lines.append("};")
    lines.append("")
    lines.append(f"inline constexpr size_t kNumStandardHeaders = {len(sorted_headers)};")
    lines.append("inline constexpr size_t kMaxHeaderIds = 192;")
    lines.append("")
    lines.append("// Converts a header key (case-insensitive) to its StandardHeaderId.")
    lines.append("// Returns StandardHeaderId::kInvalid if key is not a standard header.")
    lines.append("QUICHE_EXPORT StandardHeaderId GetStandardHeaderId(absl::string_view key);")
    lines.append("")
    lines.append("// Returns the canonical propercase string representation of a StandardHeaderId.")
    lines.append("// Returns an empty string_view if id is StandardHeaderId::kInvalid or out of range.")
    lines.append("QUICHE_EXPORT absl::string_view StandardHeaderIdToString(StandardHeaderId id);")
    lines.append("")
    lines.append("// A 192-bit (3 uint64_t words) bitmap representing a set of StandardHeaderIds.")
    lines.append("class QUICHE_EXPORT StandardHeaderBitmap {")
    lines.append(" public:")
    lines.append("  constexpr StandardHeaderBitmap() : bitmap_{0, 0, 0} {}")
    lines.append("  constexpr explicit StandardHeaderBitmap(std::array<uint64_t, 3> bitmap)")
    lines.append("      : bitmap_(bitmap) {}")
    lines.append("  constexpr StandardHeaderBitmap(uint64_t word0, uint64_t word1, uint64_t word2 = 0)")
    lines.append("      : bitmap_{word0, word1, word2} {}")
    lines.append("  constexpr StandardHeaderBitmap(std::initializer_list<StandardHeaderId> ids)")
    lines.append("      : bitmap_{0, 0, 0} {")
    lines.append("    for (StandardHeaderId id : ids) {")
    lines.append("      auto numeric_id = static_cast<uint8_t>(id);")
    lines.append("      if (numeric_id < kMaxHeaderIds) {")
    lines.append("        bitmap_[numeric_id / 64] |= (uint64_t{1} << (numeric_id % 64));")
    lines.append("      }")
    lines.append("    }")
    lines.append("  }")
    lines.append("")
    lines.append("  // Set the bit for a given StandardHeaderId.")
    lines.append("  void Set(StandardHeaderId id) {")
    lines.append("    auto numeric_id = static_cast<uint8_t>(id);")
    lines.append("    if (numeric_id < kMaxHeaderIds) {")
    lines.append("      bitmap_[numeric_id / 64] |= (uint64_t{1} << (numeric_id % 64));")
    lines.append("    }")
    lines.append("  }")
    lines.append("")
    lines.append("  void Set(uint8_t header_id) {")
    lines.append("    if (header_id < kMaxHeaderIds) {")
    lines.append("      bitmap_[header_id / 64] |= (uint64_t{1} << (header_id % 64));")
    lines.append("    }")
    lines.append("  }")
    lines.append("")
    lines.append("  // Clear the bit for a given StandardHeaderId.")
    lines.append("  void Clear(StandardHeaderId id) {")
    lines.append("    auto numeric_id = static_cast<uint8_t>(id);")
    lines.append("    if (numeric_id < kMaxHeaderIds) {")
    lines.append("      bitmap_[numeric_id / 64] &= ~(uint64_t{1} << (numeric_id % 64));")
    lines.append("    }")
    lines.append("  }")
    lines.append("")
    lines.append("  void Clear(uint8_t header_id) {")
    lines.append("    if (header_id < kMaxHeaderIds) {")
    lines.append("      bitmap_[header_id / 64] &= ~(uint64_t{1} << (header_id % 64));")
    lines.append("    }")
    lines.append("  }")
    lines.append("")
    lines.append("  // Returns true if the bit for header_id is set.")
    lines.append("  constexpr bool IsSet(StandardHeaderId id) const {")
    lines.append("    auto numeric_id = static_cast<uint8_t>(id);")
    lines.append("    if (numeric_id >= kMaxHeaderIds) return false;")
    lines.append("    return (bitmap_[numeric_id / 64] & (uint64_t{1} << (numeric_id % 64))) != 0;")
    lines.append("  }")
    lines.append("")
    lines.append("  constexpr bool IsSet(uint8_t header_id) const {")
    lines.append("    if (header_id >= kMaxHeaderIds) return false;")
    lines.append("    return (bitmap_[header_id / 64] & (uint64_t{1} << (header_id % 64))) != 0;")
    lines.append("  }")
    lines.append("")
    lines.append("  constexpr bool IsHeaderWanted(StandardHeaderId id) const {")
    lines.append("    return IsSet(id);")
    lines.append("  }")
    lines.append("")
    lines.append("  constexpr bool IsHeaderWanted(uint8_t header_id) const {")
    lines.append("    return IsSet(header_id);")
    lines.append("  }")
    lines.append("")
    lines.append("  void SetAll() {")
    lines.append("    bitmap_[0] = ~uint64_t{0};")
    lines.append("    bitmap_[1] = ~uint64_t{0};")
    lines.append("    bitmap_[2] = ~uint64_t{0};")
    lines.append("  }")
    lines.append("")
    lines.append("  void ClearAll() {")
    lines.append("    bitmap_[0] = 0;")
    lines.append("    bitmap_[1] = 0;")
    lines.append("    bitmap_[2] = 0;")
    lines.append("  }")
    lines.append("")
    lines.append("  constexpr bool IsEmpty() const {")
    lines.append("    return bitmap_[0] == 0 && bitmap_[1] == 0 && bitmap_[2] == 0;")
    lines.append("  }")
    lines.append("")
    lines.append("  constexpr const std::array<uint64_t, 3>& bitmap() const { return bitmap_; }")
    lines.append("")
    lines.append("  constexpr uint64_t word(size_t index) const { return bitmap_[index]; }")
    lines.append("")
    lines.append("  friend constexpr bool operator==(const StandardHeaderBitmap& lhs,")
    lines.append("                                   const StandardHeaderBitmap& rhs) {")
    lines.append("    return lhs.bitmap_[0] == rhs.bitmap_[0] &&")
    lines.append("           lhs.bitmap_[1] == rhs.bitmap_[1] &&")
    lines.append("           lhs.bitmap_[2] == rhs.bitmap_[2];")
    lines.append("  }")
    lines.append("")
    lines.append("  friend constexpr bool operator!=(const StandardHeaderBitmap& lhs,")
    lines.append("                                   const StandardHeaderBitmap& rhs) {")
    lines.append("    return !(lhs == rhs);")
    lines.append("  }")
    lines.append("")
    lines.append("  StandardHeaderBitmap& operator|=(const StandardHeaderBitmap& other) {")
    lines.append("    bitmap_[0] |= other.bitmap_[0];")
    lines.append("    bitmap_[1] |= other.bitmap_[1];")
    lines.append("    bitmap_[2] |= other.bitmap_[2];")
    lines.append("    return *this;")
    lines.append("  }")
    lines.append("")
    lines.append("  StandardHeaderBitmap& operator&=(const StandardHeaderBitmap& other) {")
    lines.append("    bitmap_[0] &= other.bitmap_[0];")
    lines.append("    bitmap_[1] &= other.bitmap_[1];")
    lines.append("    bitmap_[2] &= other.bitmap_[2];")
    lines.append("    return *this;")
    lines.append("  }")
    lines.append("")
    lines.append("  friend StandardHeaderBitmap operator|(StandardHeaderBitmap lhs,")
    lines.append("                                         const StandardHeaderBitmap& rhs) {")
    lines.append("    lhs |= rhs;")
    lines.append("    return lhs;")
    lines.append("  }")
    lines.append("")
    lines.append("  friend StandardHeaderBitmap operator&(StandardHeaderBitmap lhs,")
    lines.append("                                         const StandardHeaderBitmap& rhs) {")
    lines.append("    lhs &= rhs;")
    lines.append("    return lhs;")
    lines.append("  }")
    lines.append("")
    lines.append(" private:")
    lines.append("  std::array<uint64_t, 3> bitmap_{0, 0, 0};")
    lines.append("};")
    lines.append("")
    lines.append("// Bitfield of standard RFC HTTP headers.")
    lines.append("QUICHE_EXPORT extern const StandardHeaderBitmap kStandardHeadersBitmap;")
    lines.append("")
    lines.append("// Bitfield of all known multivalued headers.")
    lines.append("QUICHE_EXPORT extern const StandardHeaderBitmap kMultivaluedHeadersBitmap;")
    lines.append("")
    lines.append("}  // namespace quiche")
    lines.append("")
    lines.append("#endif  // QUICHE_BALSA_STANDARD_HEADER_MAP_H_")
    lines.append("")
    return "\n".join(lines)

def build_full_cc(has_third_party_prefix):
    """Builds standard_header_map.cc implementation file content."""
    prefix = "third_party/" if has_third_party_prefix else ""
    lines = []
    lines.append("// Copyright 2026 The Chromium Authors. All rights reserved.")
    lines.append("// Use of this source code is governed by a BSD-style license that can be")
    lines.append("// found in the LICENSE file.")
    lines.append("")
    lines.append("// THIS FILE IS AUTOMATICALLY GENERATED. DO NOT EDIT DIRECTLY.")
    lines.append(f"// To make changes, update and run {prefix}quiche/balsa/generate_standard_header_map.py")
    lines.append("")
    lines.append(f'#include "{prefix}quiche/balsa/standard_header_map.h"')
    lines.append("")
    lines.append("#include <array>")
    lines.append("#include <cstring>")
    lines.append("#include <utility>")
    lines.append("")
    lines.append(f'#include "{prefix}absl/strings/string_view.h"')
    lines.append("")
    lines.append("namespace quiche {")
    lines.append("")
    lines.append("// Static array mapping StandardHeaderId uint8_t values to canonical proper-case string views.")
    lines.append("constexpr std::array<absl::string_view, kNumStandardHeaders> kStandardHeaders = {{")
    for enum_name, name, is_mv, ref in sorted_headers:
        lines.append(f'    "{name}",')
    lines.append("}};")
    lines.append("")
    lines.append("// Pre-computed bitfield containing all standard HTTP headers.")
    lines.append("const StandardHeaderBitmap kStandardHeadersBitmap = []() {")
    lines.append("  StandardHeaderBitmap b;")
    lines.append("  for (uint8_t i = 0; i < kNumStandardHeaders; ++i) {")
    lines.append("    b.Set(static_cast<StandardHeaderId>(i));")
    lines.append("  }")
    lines.append("  return b;")
    lines.append("}();")
    lines.append("")
    lines.append("// Pre-computed bitfield containing all multivalued headers.")
    lines.append("const StandardHeaderBitmap kMultivaluedHeadersBitmap = []() {")
    lines.append("  StandardHeaderBitmap b;")
    for enum_name, name, is_mv, ref in sorted_headers:
        if is_mv:
            lines.append(f"  b.Set(StandardHeaderId::{enum_name});")
    lines.append("  return b;")
    lines.append("}();")
    lines.append("")

    swar_func = build_pure_size_first_swar_inline_function()
    lines.append(swar_func)
    lines.append("")

    lines.append("StandardHeaderId GetStandardHeaderId(absl::string_view key) {")
    lines.append("  return SwarHeaderLookup(key);")
    lines.append("}")
    lines.append("")
    lines.append("absl::string_view StandardHeaderIdToString(StandardHeaderId id) {")
    lines.append("  auto numeric_id = static_cast<uint8_t>(id);")
    lines.append("  if (numeric_id < kNumStandardHeaders) {")
    lines.append("    return kStandardHeaders[numeric_id];")
    lines.append("  }")
    lines.append('  return "";')
    lines.append("}")
    lines.append("")
    lines.append("}  // namespace quiche")
    lines.append("")
    return "\n".join(lines)

def update_standard_header_map(script_dir):
    h_path = os.path.join(script_dir, "standard_header_map.h")
    cc_path = os.path.join(script_dir, "standard_header_map.cc")

    has_third_party_prefix = "third_party/quiche" in cc_path or os.path.exists(
        os.path.join(script_dir, "../../../third_party")
    )

    if os.path.exists(h_path):
        with open(h_path, "w") as f:
            f.write(build_header_h(has_third_party_prefix))
        print(f"Successfully generated {h_path}")

    if os.path.exists(cc_path):
        with open(cc_path, "w") as f:
            f.write(build_full_cc(has_third_party_prefix))
        print(f"Successfully generated {cc_path}")

if __name__ == "__main__":
    script_dir = os.path.dirname(os.path.abspath(__file__))
    update_standard_header_map(script_dir)
