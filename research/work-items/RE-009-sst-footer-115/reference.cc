// An offline fixture producer using the published RocksDB 8.1.1 API.
#include "table/format.h"
#include <cstdio>
#include <cstdlib>

int main() {
  for (unsigned version : {0U, 5U}) {
    rocksdb::FooterBuilder builder;
    builder.Build(0x88e241b785f4cff7ULL, version, 1000, rocksdb::kCRC32c,
                  rocksdb::BlockHandle(300, 27), rocksdb::BlockHandle(512, 65));
    rocksdb::Slice tail = builder.GetSlice();
    rocksdb::Footer footer;
    if (!footer.DecodeFrom(tail, 1000, 0x88e241b785f4cff7ULL).ok()) return 1;
    std::printf("v%u %zu %llu:%llu %llu:%llu ", footer.format_version(), tail.size(),
                (unsigned long long)footer.metaindex_handle().offset(),
                (unsigned long long)footer.metaindex_handle().size(),
                (unsigned long long)footer.index_handle().offset(),
                (unsigned long long)footer.index_handle().size());
    for (unsigned char byte : tail.ToString()) std::printf("%02x", byte);
    std::puts("");
  }
}
