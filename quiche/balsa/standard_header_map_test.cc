// Copyright 2021 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/balsa/standard_header_map.h"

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
    EXPECT_EQ(GetStandardHeaderId(name), id)
        << "Header name '" << name << "' did not map back to ID " << static_cast<int>(i);
  }
}

TEST(StandardHeaderMapTest, AllLegacyHashSetHeadersExistInEnumMap) {
  const auto& legacy_set = GetStandardHeaderSet();
  EXPECT_FALSE(legacy_set.empty());

  for (absl::string_view header_name : legacy_set) {
    StandardHeaderId id = GetStandardHeaderId(header_name);
    EXPECT_NE(id, StandardHeaderId::kInvalid)
        << "Legacy header '" << header_name << "' missing from StandardHeaderId enum";

    EXPECT_EQ(absl::AsciiStrToLower(StandardHeaderIdToString(id)),
              absl::AsciiStrToLower(header_name))
        << "Propercase string for ID " << static_cast<int>(id)
        << " doesn't match legacy header name '" << header_name << "'";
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

TEST(StandardHeaderMapTest, HeaderFilterPolicy) {
  HeaderFilterPolicy policy{
      StandardHeaderId::kHost,
      StandardHeaderId::kContentLength,
      StandardHeaderId::kUserAgent,
  };

  EXPECT_TRUE(policy.IsHeaderWanted(StandardHeaderId::kHost));
  EXPECT_TRUE(policy.IsHeaderWanted(StandardHeaderId::kContentLength));
  EXPECT_TRUE(policy.IsHeaderWanted(StandardHeaderId::kUserAgent));
  EXPECT_FALSE(policy.IsHeaderWanted(StandardHeaderId::kCookie));
}

TEST(StandardHeaderMapTest, GetStandardHeaderSetCompatibility) {
  const auto& set = GetStandardHeaderSet();
  EXPECT_TRUE(set.contains("host"));
  EXPECT_TRUE(set.contains("content-length"));
  EXPECT_TRUE(set.contains("cookie"));
  EXPECT_FALSE(set.contains("x-non-existent-header"));
}

}  // namespace
}  // namespace test
}  // namespace quiche
