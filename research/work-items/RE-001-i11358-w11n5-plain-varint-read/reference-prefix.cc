// SPDX-License-Identifier: MIT
// Offline adapter; replay inserts three unchanged functions from licensed
// local RocksDB 8.1.1 sources after this declaration block.
#include <algorithm>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
struct Slice {
  const char* p = ""; size_t n = 0;
  const char* data() const { return p; }
  size_t size() const { return n; }
};
struct Info { uint32_t data_end_offset; };
struct PlainTableFileReader {
  Info* file_info_;
  const std::string* data;
  bool mmap, fail;
  uint32_t request = 999, calls = 0;
  bool Read(uint32_t offset, uint32_t len, Slice* out) {
    if (!mmap) { ++calls; request = len; if (fail) return false; }
    *out = Slice{data->data() + offset, len}; return true;
  }
  bool ReadVarint32NonMmap(uint32_t, uint32_t*, uint32_t*);
};
