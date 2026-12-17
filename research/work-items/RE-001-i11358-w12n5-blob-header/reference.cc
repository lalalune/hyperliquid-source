// SPDX-License-Identifier: MIT
// Test adapter only. Decoder is the unchanged local licensed RocksDB source.
#include "db/blob/blob_log_format.h"
#include <iostream>
#include <sstream>
#include <string>
int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    std::istringstream in(line);
    uint64_t v, cf, compression, ttl, lo, hi;
    std::string hex, bytes;
    in >> v >> cf >> compression >> ttl >> lo >> hi >> hex;
    if (hex != "-") for (size_t i=0; i<hex.size(); i+=2)
      bytes.push_back(static_cast<char>(std::stoul(hex.substr(i,2),nullptr,16)));
    rocksdb::BlobLogHeader h;
    h.version=v; h.column_family_id=cf;
    h.compression=static_cast<rocksdb::CompressionType>(compression);
    h.has_ttl=ttl; h.expiration_range={lo,hi};
    auto status=h.DecodeFrom(rocksdb::Slice(bytes));
    std::cout << unsigned(status.code()) << ' ' << h.version << ' ' << h.column_family_id
      << ' ' << unsigned(h.compression) << ' ' << h.has_ttl << ' '
      << h.expiration_range.first << ' ' << h.expiration_range.second
      << '|' << status.ToString() << '\n';
  }
}
