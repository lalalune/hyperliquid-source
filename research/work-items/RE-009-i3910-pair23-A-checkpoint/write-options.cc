// Compare the public 8.1.1 WriteOptions layout with the observed constructor.
// No native RocksDB library or captured code is linked into this probe.
#include <cstddef>
#include <cstdio>
#include <rocksdb/options.h>

using rocksdb::WriteOptions;
static_assert(sizeof(WriteOptions) == 24);
static_assert(offsetof(WriteOptions, sync) == 0);
static_assert(offsetof(WriteOptions, disableWAL) == 1);
static_assert(offsetof(WriteOptions, ignore_missing_column_families) == 2);
static_assert(offsetof(WriteOptions, no_slowdown) == 3);
static_assert(offsetof(WriteOptions, low_pri) == 4);
static_assert(offsetof(WriteOptions, memtable_insert_hint_per_batch) == 5);
static_assert(offsetof(WriteOptions, rate_limiter_priority) == 8);
static_assert(offsetof(WriteOptions, protection_bytes_per_key) == 16);

int main() {
    WriteOptions w;
    std::printf("%zu %d %d %d %d %d %d %d %zu\n",
                sizeof(w), int(w.sync), int(w.disableWAL),
                int(w.ignore_missing_column_families), int(w.no_slowdown),
                int(w.low_pri), int(w.memtable_insert_hint_per_batch),
                int(w.rate_limiter_priority), w.protection_bytes_per_key);
}
