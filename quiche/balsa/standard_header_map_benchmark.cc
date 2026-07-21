// Copyright 2021 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/balsa/standard_header_map.h"

#include <vector>

#include "benchmark/benchmark.h"
#include "absl/strings/string_view.h"

namespace quiche {
namespace test {
namespace {

// Multivalued bitmap definition matching header_properties logic
constexpr StandardHeaderBitmap kMultivaluedBitmap{
    StandardHeaderId::kAccept,
    StandardHeaderId::kAcceptCharset,
    StandardHeaderId::kAcceptEncoding,
    StandardHeaderId::kAcceptLanguage,
    StandardHeaderId::kAcceptRanges,
    StandardHeaderId::kAccessControlAllowHeaders,
    StandardHeaderId::kAccessControlAllowMethods,
    StandardHeaderId::kAccessControlExposeHeaders,
    StandardHeaderId::kAccessControlRequestHeaders,
    StandardHeaderId::kAllow,
    StandardHeaderId::kCacheControl,
    StandardHeaderId::kConnection,
    StandardHeaderId::kContentEncoding,
    StandardHeaderId::kContentLanguage,
    StandardHeaderId::kExpect,
    StandardHeaderId::kIfMatch,
    StandardHeaderId::kIfNoneMatch,
    StandardHeaderId::kLink,
    StandardHeaderId::kPragma,
    StandardHeaderId::kProxyAuthenticate,
    StandardHeaderId::kTe,
    StandardHeaderId::kSecWebsocketExtensions,
    StandardHeaderId::kSetCookie,
    StandardHeaderId::kTrailer,
    StandardHeaderId::kTransferEncoding,
    StandardHeaderId::kUpgrade,
    StandardHeaderId::kVary,
    StandardHeaderId::kVia,
    StandardHeaderId::kWarning,
    StandardHeaderId::kWwwAuthenticate,
};

// BEFORE: Legacy header lookup & formatting pipeline
void BM_LegacyEndToEndHeaderProcessing(benchmark::State& state) {
  const auto& set = GetStandardHeaderSet();
  std::vector<absl::string_view> headers = {
      "host", "content-length", "content-type", "cookie", "user-agent",
      "accept", "authorization", "via", "custom-header", "x-forwarded-for"};

  for (auto s : state) {
    for (absl::string_view header : headers) {
      // 1. Check set membership
      bool exists = set.contains(header);
      // 2. Retrieve proper-case string
      absl::string_view proper_case;
      auto it = set.find(header);
      if (it != set.end()) {
        proper_case = *it;
      }
      // 3. Multivalued property check
      bool is_multivalued = set.contains(header);

      benchmark::DoNotOptimize(exists);
      benchmark::DoNotOptimize(proper_case);
      benchmark::DoNotOptimize(is_multivalued);
    }
  }
}

// AFTER: Optimized StandardHeaderId & bitmap pipeline
void BM_OptimizedEndToEndHeaderProcessing(benchmark::State& state) {
  std::vector<absl::string_view> headers = {
      "host", "content-length", "content-type", "cookie", "user-agent",
      "accept", "authorization", "via", "custom-header", "x-forwarded-for"};

  for (auto s : state) {
    for (absl::string_view header : headers) {
      // 1. Lookup 1-byte enum ID once
      StandardHeaderId id = GetStandardHeaderId(header);
      // 2. O(1) Proper-case string lookup
      absl::string_view proper_case = StandardHeaderIdToString(id);
      // 3. O(1) Bitmask property check
      bool is_multivalued = (id != StandardHeaderId::kInvalid) && kMultivaluedBitmap.IsSet(id);

      benchmark::DoNotOptimize(id);
      benchmark::DoNotOptimize(proper_case);
      benchmark::DoNotOptimize(is_multivalued);
    }
  }
}

BENCHMARK(BM_LegacyEndToEndHeaderProcessing);
BENCHMARK(BM_OptimizedEndToEndHeaderProcessing);

}  // namespace
}  // namespace test
}  // namespace quiche
