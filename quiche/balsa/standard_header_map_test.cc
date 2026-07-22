// Copyright 2026 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/balsa/standard_header_map.h"

#include <string>
#include "absl/strings/ascii.h"
#include "quiche/common/platform/api/quiche_test.h"

namespace quiche {
namespace test {
namespace {

TEST(StandardHeaderMapTest, BasicHeaderLookups) {
  EXPECT_EQ(GetStandardHeaderId("Host"), StandardHeaderId::kHost);
  EXPECT_EQ(GetStandardHeaderId("host"), StandardHeaderId::kHost);
  EXPECT_EQ(GetStandardHeaderId("HOST"), StandardHeaderId::kHost);

  EXPECT_EQ(GetStandardHeaderId("Content-Length"), StandardHeaderId::kContentLength);
  EXPECT_EQ(GetStandardHeaderId("content-length"), StandardHeaderId::kContentLength);

  EXPECT_EQ(GetStandardHeaderId("Cookie"), StandardHeaderId::kCookie);
  EXPECT_EQ(GetStandardHeaderId("cookie"), StandardHeaderId::kCookie);

  EXPECT_EQ(GetStandardHeaderId("X-NonExistent-Header-12345"), StandardHeaderId::kInvalid);
}

TEST(StandardHeaderMapTest, StandardHeaderIdToString) {
  EXPECT_EQ(StandardHeaderIdToString(StandardHeaderId::kHost), "Host");
  EXPECT_EQ(StandardHeaderIdToString(StandardHeaderId::kContentLength), "Content-Length");
  EXPECT_EQ(StandardHeaderIdToString(StandardHeaderId::kCookie), "Cookie");
  EXPECT_EQ(StandardHeaderIdToString(StandardHeaderId::kWwwAuthenticate), "WWW-Authenticate");
  EXPECT_EQ(StandardHeaderIdToString(StandardHeaderId::kInvalid), "");
}

TEST(StandardHeaderMapTest, AllStandardHeadersRoundTrip) {
  for (uint8_t i = 0; i < kNumStandardHeaders; ++i) {
    auto id = static_cast<StandardHeaderId>(i);
    absl::string_view name = StandardHeaderIdToString(id);
    EXPECT_FALSE(name.empty()) << "Header ID " << static_cast<int>(i) << " has empty string representation";

    // 1. Canonical proper-case lookup
    EXPECT_EQ(GetStandardHeaderId(name), id)
        << "Header name '" << name << "' did not map back to ID " << static_cast<int>(i);

    // 2. Lowercase lookup
    std::string lower_name = absl::AsciiStrToLower(name);
    EXPECT_EQ(GetStandardHeaderId(lower_name), id)
        << "Lowercase header name '" << lower_name << "' did not map back to ID " << static_cast<int>(i);

    // 3. Uppercase lookup
    std::string upper_name = absl::AsciiStrToUpper(name);
    EXPECT_EQ(GetStandardHeaderId(upper_name), id)
        << "Uppercase header name '" << upper_name << "' did not map back to ID " << static_cast<int>(i);
  }
}

TEST(StandardHeaderMapTest, AllStandardHeadersExistInBitfieldMap) {
  for (uint8_t i = 0; i < kNumStandardHeaders; ++i) {
    auto id = static_cast<StandardHeaderId>(i);
    absl::string_view name = StandardHeaderIdToString(id);

    EXPECT_NE(id, StandardHeaderId::kInvalid);
    EXPECT_TRUE(kStandardHeadersBitmap.IsSet(id))
        << "Header '" << name << "' (ID " << static_cast<int>(id) << ") missing from kStandardHeadersBitmap";
    EXPECT_EQ(GetStandardHeaderId(name), id);
  }
}

TEST(StandardHeaderMapTest, BitmapOperations) {
  StandardHeaderBitmap bitmap;
  EXPECT_TRUE(bitmap.IsEmpty());

  bitmap.Set(StandardHeaderId::kHost);
  EXPECT_FALSE(bitmap.IsEmpty());
  EXPECT_TRUE(bitmap.IsSet(StandardHeaderId::kHost));
  EXPECT_FALSE(bitmap.IsSet(StandardHeaderId::kContentLength));

  bitmap.Set(StandardHeaderId::kContentLength);
  EXPECT_TRUE(bitmap.IsSet(StandardHeaderId::kContentLength));

  bitmap.Clear(StandardHeaderId::kHost);
  EXPECT_FALSE(bitmap.IsSet(StandardHeaderId::kHost));
  EXPECT_TRUE(bitmap.IsSet(StandardHeaderId::kContentLength));

  bitmap.ClearAll();
  EXPECT_TRUE(bitmap.IsEmpty());
}

TEST(StandardHeaderMapTest, BitmapBitwiseOperators) {
  StandardHeaderBitmap b1{StandardHeaderId::kHost};
  StandardHeaderBitmap b2{StandardHeaderId::kContentLength};

  StandardHeaderBitmap b3 = b1 | b2;
  EXPECT_TRUE(b3.IsSet(StandardHeaderId::kHost));
  EXPECT_TRUE(b3.IsSet(StandardHeaderId::kContentLength));

  StandardHeaderBitmap b4 = b3 & b1;
  EXPECT_TRUE(b4.IsSet(StandardHeaderId::kHost));
  EXPECT_FALSE(b4.IsSet(StandardHeaderId::kContentLength));
}

TEST(StandardHeaderMapTest, InitializerListConstructor) {
  StandardHeaderBitmap bitmap{StandardHeaderId::kHost, StandardHeaderId::kCookie, StandardHeaderId::kAuthorization};
  EXPECT_TRUE(bitmap.IsSet(StandardHeaderId::kHost));
  EXPECT_TRUE(bitmap.IsSet(StandardHeaderId::kCookie));
  EXPECT_TRUE(bitmap.IsSet(StandardHeaderId::kAuthorization));
  EXPECT_FALSE(bitmap.IsSet(StandardHeaderId::kContentLength));
}

TEST(StandardHeaderMapTest, DistinctBitmaps) {
  // 1. kStandardHeadersBitmap: Contains all standard headers.
  EXPECT_TRUE(kStandardHeadersBitmap.IsSet(StandardHeaderId::kHost));
  EXPECT_TRUE(kStandardHeadersBitmap.IsSet(StandardHeaderId::kWwwAuthenticate));
  EXPECT_FALSE(kStandardHeadersBitmap.IsSet(StandardHeaderId::kInvalid));

  // 2. kMultivaluedHeadersBitmap: Contains all multivalued headers.
  EXPECT_TRUE(kMultivaluedHeadersBitmap.IsSet(StandardHeaderId::kAccept));
  EXPECT_TRUE(kMultivaluedHeadersBitmap.IsSet(StandardHeaderId::kCacheControl));
  EXPECT_FALSE(kMultivaluedHeadersBitmap.IsSet(StandardHeaderId::kHost));
  EXPECT_FALSE(kMultivaluedHeadersBitmap.IsSet(StandardHeaderId::kContentLength));
}

}  // namespace
}  // namespace test
}  // namespace quiche
