// Compile only. Private members and libstdc++ internals are intentional ABI checks.
#include "db/db_impl/db_impl.h"
#include <cstddef>
#include <cerrno>

using namespace rocksdb;
static_assert(EBUSY == 16 && ETIMEDOUT == 110);
static_assert(offsetof(DBImpl, wal_manager_) == 0x1518);
static_assert(sizeof(WalManager) == 0x168);
static_assert(offsetof(WalManager, read_first_record_cache_mutex_.mu_) == 0x110);
static_assert(offsetof(WalManager, io_tracer_._M_refcount._M_pi) == 0x160);
static_assert(offsetof(WalManager, fs_.fs_tracer_._M_refcount._M_pi) == 0xd0);
static_assert(offsetof(WalManager, fs_.io_tracer_._M_refcount._M_pi) == 0xc0);
static_assert(offsetof(WalManager, fs_.fs_._M_refcount._M_pi) == 0xb0);

using RecordMap = decltype(WalManager::read_first_record_cache_);
using Bag = decltype(IOOptions::property_bag);
static_assert(offsetof(WalManager, read_first_record_cache_) == 0xd8);
static_assert(offsetof(WalManager, file_options_.io_options.property_bag) == 0x58);
template<class Map, unsigned node_size>
constexpr bool check_map() {
    using Table = typename Map::_Hashtable;
    static_assert(offsetof(Map, _M_h) == 0);
    static_assert(offsetof(Table, _M_buckets) == 0);
    static_assert(offsetof(Table, _M_bucket_count) == 8);
    static_assert(offsetof(Table, _M_before_begin._M_nxt) == 0x10);
    static_assert(offsetof(Table, _M_element_count) == 0x18);
    static_assert(offsetof(Table, _M_single_bucket) == 0x30);
    static_assert(sizeof(typename Table::__node_type) == node_size);
    return true;
}
static_assert(check_map<RecordMap, 0x18>());
static_assert(check_map<Bag, 0x50>());
