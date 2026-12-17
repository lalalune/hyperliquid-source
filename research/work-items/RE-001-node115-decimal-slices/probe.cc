// Offline consumer of the public RocksDB APIs. No database or file is opened.
#include <cstdint>
#include <cstdio>
#include "file/filename.h"
#include "rocksdb/slice.h"
#include "util/string_util.h"

int main() {
  for (unsigned int n = 0; n <= 65535; ++n) {
    const char raw[] = {char(n), char(n >> 8)};
    rocksdb::Slice view(raw, 2);
    uint64_t value = UINT64_MAX;
    const bool ok = rocksdb::ConsumeDecimalNumber(&view, &value);
    const unsigned char row[] = {static_cast<unsigned char>(ok),
      static_cast<unsigned char>(value), static_cast<unsigned char>(view.size())};
    if (value > 99 || view.size() > 2 || view.data() != raw + 2 - view.size() ||
        std::fwrite(row, 1, sizeof(row), stdout) != sizeof(row)) return 1;
  }
  for (const char* name : {"MANIFEST-12", "MANIFEST-12x", "METADB-12", "METADB-12x",
                           "OPTIONS-12x", "OPTIONS-12x.dbtmp", "LOG.old.12x",
                           "12", "12.", "12.sst", "12x.sst", "12.log", "CURRENT",
                           "12.ldb", "12.blob", "archive/12.log", "12.dbtmp",
                           "METADB-18446744073709551615", "METADB-18446744073709551616"}) {
    uint64_t number = 0;
    rocksdb::FileType type{};
    const bool ok = rocksdb::ParseFileName(name, &number, "LOG", &type, nullptr);
    if (ok) std::fprintf(stderr, "%s %llu %d\n", name,
                         static_cast<unsigned long long>(number), static_cast<int>(type));
    else std::fprintf(stderr, "%s rejected\n", name);
  }
}
