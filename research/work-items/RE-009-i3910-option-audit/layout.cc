// Measure the ABI in a relocatable object. No code is executed here.
#include <cstddef>
#include <cstdint>
#include "rocksdb/db.h"
#include "options/cf_options.h"
#include "utilities/checkpoint/checkpoint_impl.h"
using namespace rocksdb;
extern "C" const std::uint64_t layout[] = {
    sizeof(Options), sizeof(DBOptions), sizeof(ColumnFamilyOptions),
    sizeof(ColumnFamilyDescriptor), offsetof(ColumnFamilyDescriptor, options),
    offsetof(DBOptions, wal_compression), offsetof(DBOptions, persist_stats_to_disk),
    offsetof(ColumnFamilyOptions, compression_per_level),
    offsetof(ColumnFamilyOptions, write_buffer_size),
    offsetof(ColumnFamilyOptions, compression),
    offsetof(ColumnFamilyOptions, bottommost_compression),
    offsetof(ColumnFamilyOptions, table_factory), kNoCompression, kSnappyCompression,
    kDisableCompressionOption, sizeof(Checkpoint), sizeof(CheckpointImpl),
    offsetof(ColumnFamilyOptions, compaction_style), kCompactionStyleLevel,
    kCompactionStyleUniversal, offsetof(ImmutableCFOptions, compaction_style),
    offsetof(MutableCFOptions, compression),
    offsetof(MutableCFOptions, bottommost_compression),
    offsetof(MutableCFOptions, compression_per_level),
    offsetof(MutableCFOptions, compaction_options_universal)
        + offsetof(CompactionOptionsUniversal, compression_size_percent)
};
