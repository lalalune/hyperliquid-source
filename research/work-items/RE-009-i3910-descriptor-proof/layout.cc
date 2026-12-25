// Static ABI measurements in the object file. No constructor or user code runs.
#include <cstddef>
#include "rocksdb/db.h"
#include "rocksdb/table.h"
using namespace rocksdb;

extern "C" const std::size_t offsets[] = {
    sizeof(std::string), sizeof(ColumnFamilyOptions), sizeof(ColumnFamilyDescriptor),
    alignof(ColumnFamilyDescriptor), offsetof(ColumnFamilyDescriptor, name),
    offsetof(ColumnFamilyDescriptor, options), sizeof(DBOptions), sizeof(Options),
    offsetof(Options, create_if_missing), offsetof(Options, db_host_id),
    offsetof(Options, write_buffer_size), offsetof(Options, table_factory),
    sizeof(BlockBasedTableOptions), offsetof(BlockBasedTableOptions, block_cache),
    offsetof(BlockBasedTableOptions, block_size), offsetof(DBOptions, persist_stats_to_disk)
};
