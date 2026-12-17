#include "db/db_impl/db_impl.h"
#include <cstddef>
#include <type_traits>

using namespace rocksdb;
using Group = std::vector<FileMetaData*>;
static_assert(sizeof(int) == 4 && sizeof(void*) == 8);
static_assert(offsetof(DBImpl, mutex_) == 0x700);
static_assert(offsetof(ColumnFamilyData, current_) == 0x30);
static_assert(offsetof(Version, storage_info_) == 0x40);
static_assert(offsetof(VersionStorageInfo, level_max_bytes_) == 0x18);
static_assert(offsetof(VersionStorageInfo, files_) == 0xa98);
static_assert(std::is_same_v<decltype(VersionStorageInfo::files_), Group*>);
static_assert(std::is_same_v<decltype(VersionStorageInfo::level_max_bytes_), std::vector<uint64_t>>);
static_assert(offsetof(std::vector<uint64_t>, _M_impl._M_start) == 0);
static_assert(sizeof(Group) == 24);
static_assert(offsetof(Group, _M_impl._M_start) == 0);
static_assert(offsetof(Group, _M_impl._M_finish) == 8);
static_assert(offsetof(FileMetaData, fd.file_size) == 0x10);
static_assert(offsetof(DBImpl, refitting_level_) == 0x1688);
static_assert(offsetof(ColumnFamilyData, ioptions_.num_levels) == 0x650);
static_assert(offsetof(ColumnFamilyData, mutable_cf_options_) == 0x6c0);
