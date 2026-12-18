// Offline driver, SPDX-License-Identifier: MIT. Decoder is licensed upstream code.
#include <iostream>
#include <string>
#include "db/seqno_to_time_mapping.h"
#include "rocksdb/slice.h"
int main() {
  std::string hex;
  while (std::getline(std::cin, hex)) {
    std::string bytes;
    if (hex != "-") for (size_t i=0; i<hex.size(); i+=2)
      bytes.push_back(static_cast<char>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    rocksdb::Slice input(bytes);
    rocksdb::SeqnoToTimeMapping::SeqnoTimePair p(0x1122334455667788ULL, 0x8877665544332211ULL);
    auto status = p.Decode(input);
    int code = status.ok() ? 0 : (status.ToString().find("Invalid time") != std::string::npos ? 2 : 1);
    std::cout << code << ' ' << bytes.size()-input.size() << ' ' << p.seqno << ' ' << p.time << '\n';
  }
}
