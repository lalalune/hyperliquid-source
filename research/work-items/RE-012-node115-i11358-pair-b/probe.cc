// Test-only C boundary. The WriteOptions constructor/destructor are vendor code.
#include <rocksdb/c.h>
#include <rocksdb/options.h>
#include <cstdlib>
#include <cstring>
#include <string>

using rocksdb::WriteOptions;
#include "options.inc"

static_assert(rocksdb::Env::IO_USER == 3 && rocksdb::Env::IO_TOTAL == 4);
static_assert(sizeof(WriteOptions) == 24 && offsetof(WriteOptions, sync) == 0 &&
    offsetof(WriteOptions, disableWAL) == 1 &&
    offsetof(WriteOptions, ignore_missing_column_families) == 2 &&
    offsetof(WriteOptions, no_slowdown) == 3 && offsetof(WriteOptions, low_pri) == 4 &&
    offsetof(WriteOptions, memtable_insert_hint_per_batch) == 5 &&
    offsetof(WriteOptions, rate_limiter_priority) == 8 &&
    offsetof(WriteOptions, protection_bytes_per_key) == 16);

// Stand-ins for open and batch storage. No RocksDB files are created.
struct rocksdb_t {};
struct rocksdb_options_t {};
struct rocksdb_block_based_table_options_t {};
struct rocksdb_cache_t {};
struct rocksdb_writebatch_t { std::string key; unsigned count = 0; };

rocksdb_t* rocksdb_open(const rocksdb_options_t*, const char*, char**) { return new rocksdb_t; }
void rocksdb_close(rocksdb_t* p) { delete p; }
rocksdb_options_t* rocksdb_options_create() { return new rocksdb_options_t; }
void rocksdb_options_destroy(rocksdb_options_t* p) { delete p; }
rocksdb_cache_t* rocksdb_cache_create_lru(size_t) { return new rocksdb_cache_t; }
void rocksdb_cache_destroy(rocksdb_cache_t* p) { delete p; }
using Blocks = rocksdb_block_based_table_options_t;
Blocks* rocksdb_block_based_options_create() { return new Blocks; }
void rocksdb_block_based_options_destroy(Blocks* p) { delete p; }
void rocksdb_block_based_options_set_block_size(Blocks*, size_t) {}
void rocksdb_block_based_options_set_block_cache(Blocks*, rocksdb_cache_t*) {}
void rocksdb_options_set_block_based_table_factory(rocksdb_options_t*, Blocks*) {}
void rocksdb_options_set_create_if_missing(rocksdb_options_t*, unsigned char) {}
void rocksdb_options_set_write_buffer_size(rocksdb_options_t*, size_t) {}

rocksdb_writebatch_t* rocksdb_writebatch_create() { return new rocksdb_writebatch_t; }
void rocksdb_writebatch_destroy(rocksdb_writebatch_t* p) { delete p; }
void rocksdb_writebatch_delete(rocksdb_writebatch_t* b, const char* k, size_t n) {
    b->key.assign(k, n);
    b->count++;
}
void rocksdb_writebatch_put(rocksdb_writebatch_t*, const char*, size_t, const char*, size_t) {
    std::abort();
}

extern "C" bool observe_write(const uint64_t*, unsigned, const char*, size_t);
void rocksdb_write(rocksdb_t*, const rocksdb_writeoptions_t* o, rocksdb_writebatch_t* b, char** error) {
    const auto& w = o->rep;
    uint64_t fields[] = {w.sync, w.disableWAL, w.ignore_missing_column_families,
        w.no_slowdown, w.low_pri, w.memtable_insert_hint_per_batch,
        static_cast<uint64_t>(w.rate_limiter_priority), w.protection_bytes_per_key};
    if (observe_write(fields, b->count, b->key.data(), b->key.size()))
        *error = strdup("fixture write failed");
}

// Other branches retained by the linker must never run in this fixture.
using Opt = const rocksdb_options_t*;
using Names = const char* const*;
using Families = rocksdb_column_family_handle_t**;
void rocksdb_column_family_handle_destroy(rocksdb_column_family_handle_t*) { std::abort(); }
void rocksdb_env_destroy(rocksdb_env_t*) { std::abort(); }
rocksdb_t* rocksdb_open_with_ttl(Opt, const char*, int, char**) { std::abort(); }
rocksdb_t* rocksdb_open_for_read_only(Opt, const char*, unsigned char, char**) { std::abort(); }
rocksdb_t* rocksdb_open_as_secondary(Opt, const char*, const char*, char**) { std::abort(); }
rocksdb_t* rocksdb_open_column_families(Opt, const char*, int, Names, Opt const*, Families, char**) { std::abort(); }
rocksdb_t* rocksdb_open_column_families_with_ttl(Opt, const char*, int, Names, Opt const*, Families, const int*, char**) { std::abort(); }
rocksdb_t* rocksdb_open_for_read_only_column_families(Opt, const char*, int, Names, Opt const*, Families, unsigned char, char**) { std::abort(); }
rocksdb_t* rocksdb_open_as_secondary_column_families(Opt, const char*, const char*, int, Names, Opt const*, Families, char**) { std::abort(); }
