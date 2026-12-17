#include "table/format.h"
#include <cstdio>
int main() {
  rocksdb::BlockHandle previous(300, 70);
  for (unsigned size : {47U, 70U, 150U}) {
    for (bool delta : {false,true}) for (bool key : {false,true}) {
      rocksdb::IndexValue row({375, size}, rocksdb::Slice("k\0x", 3));
      std::string bytes;
      row.EncodeTo(&bytes, key, delta ? &previous : nullptr);
      rocksdb::Slice input(bytes);
      rocksdb::IndexValue decoded;
      if (!decoded.DecodeFrom(&input, key, delta ? &previous : nullptr).ok() || !input.empty()) return 1;
      std::printf("%d %d %llu %llu ", delta, key, (unsigned long long) decoded.handle.offset(), (unsigned long long) decoded.handle.size());
      for (unsigned char byte : bytes) std::printf("%02x",byte);
      std::puts("");
    }
  }
}
