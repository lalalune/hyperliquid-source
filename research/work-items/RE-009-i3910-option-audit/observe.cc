// Synchronous calls on the Rust fixture's main thread. C functions delegate
// exactly once, with the same pointers. Never log paths, addresses or errors.
#include <cassert>
#include <cstdio>
#include <cstring>
#include "rocksdb/c.h"
#include "rocksdb/db.h"
#include "rocksdb/utilities/options_util.h"

static thread_local struct State {
    size_t cache, block;
    rocksdb_checkpoint_t* wrapper;
    void* impl;
    bool deleting;
    char* error;
    const char* operation;
} state;

extern "C" {
#define REAL(name) decltype(name) __real_##name
REAL(rocksdb_cache_create_lru);
REAL(rocksdb_block_based_options_set_block_size);
REAL(rocksdb_open);
REAL(rocksdb_open_column_families);
REAL(rocksdb_checkpoint_object_create);
REAL(rocksdb_checkpoint_object_destroy);
REAL(rocksdb_checkpoint_create);
void __real_free(void*);
void __real__ZdlPvm(void*, size_t);

rocksdb_cache_t* __wrap_rocksdb_cache_create_lru(size_t cap) {
    state.cache = cap;
    return __real_rocksdb_cache_create_lru(cap);
}

void __wrap_rocksdb_block_based_options_set_block_size(
    rocksdb_block_based_table_options_t* options, size_t block) {
    state.block = block;
    __real_rocksdb_block_based_options_set_block_size(options, block);
}

rocksdb_t* __wrap_rocksdb_open(const rocksdb_options_t* opts, const char* path, char** error) {
    assert(!state.error && !*error);
    auto* db = __real_rocksdb_open(opts, path, error);
    if (*error) {
        assert(!db);
        state.operation = "open";
        state.error = *error;
    } else {
        assert(db);
        auto* o = const_cast<rocksdb_options_t*>(opts);
        std::fprintf(stderr,
            "open cache=%zu block=%zu create=%d write=%zu mode=%d bottom=%d wal=%d\n",
            state.cache, state.block, rocksdb_options_get_create_if_missing(o),
            rocksdb_options_get_write_buffer_size(o), rocksdb_options_get_compression(o),
            rocksdb_options_get_bottommost_compression(o), rocksdb_options_get_wal_compression(o));
        rocksdb::DBOptions db_options;
        std::vector<rocksdb::ColumnFamilyDescriptor> descriptors;
        auto status = rocksdb::LoadLatestOptions(
            rocksdb::ConfigOptions(), path, &db_options, &descriptors);
        assert(status.ok() && descriptors.size() == 1 && descriptors[0].name == "default");
        const auto& family = descriptors[0].options;
        std::fprintf(stderr,
            "reloaded mode=%d bottom=%d per-level=%zu style=%d wal=%d stats=%d\n",
            int(family.compression), int(family.bottommost_compression),
            family.compression_per_level.size(), int(family.compaction_style),
            int(db_options.wal_compression), db_options.persist_stats_to_disk);
    }
    state.block = state.cache = 0;
    return db;
}

rocksdb_t* __wrap_rocksdb_open_column_families(
    const rocksdb_options_t* opts, const char* path, int n, const char* const* names,
    const rocksdb_options_t* const* cf, rocksdb_column_family_handle_t** handles, char** err) {
    std::fprintf(stderr, "named-open families=%d\n", n);
    return __real_rocksdb_open_column_families(opts, path, n, names, cf, handles, err);
}

rocksdb_checkpoint_t* __wrap_rocksdb_checkpoint_object_create(rocksdb_t* db, char** error) {
    assert(!state.wrapper && !state.impl && !state.error && !*error);
    // db/c.cc defines rocksdb_t as one DB* member for this pinned revision.
    rocksdb::DB* instance = nullptr;
    std::memcpy(&instance, db, sizeof(instance));
    rocksdb::TablePropertiesCollection tables;
    auto status = instance->GetPropertiesOfAllTables(&tables);
    assert(status.ok() && !tables.empty());
    for (const auto& [unused, properties] : tables) {
        assert(properties->column_family_name == "default");
        assert(properties->compression_name == "Snappy");
        std::fprintf(stderr, "table family=default compression=%s\n",
            properties->compression_name.c_str());
    }
    auto* cp = __real_rocksdb_checkpoint_object_create(db, error);
    assert(cp && !*error);
    state.wrapper = cp;
    // In this specific c.cc the single first member of the C handle is rep.
    std::memcpy(&state.impl, cp, sizeof(void*));
    assert(state.impl && cp != state.impl);
    std::fprintf(stderr, "checkpoint-new distinct=1\n");
    return cp;
}

void __wrap_rocksdb_checkpoint_create(
    rocksdb_checkpoint_t* cp, const char* dest, uint64_t flush, char** error) {
    assert(cp == state.wrapper && !state.error && !*error);
    __real_rocksdb_checkpoint_create(cp, dest, flush, error);
    if (*error) {
        state.error = *error;
        state.operation = "checkpoint";
    }
    std::fprintf(stderr, "checkpoint-create flush=%llu error=%d\n",
        (unsigned long long)flush, *error != nullptr);
}

void __wrap_free(void* ptr) {
    if (ptr && ptr == state.error) {
        state.error = nullptr;
        std::fprintf(stderr, "libc-free error=%s\n", state.operation);
    }
    __real_free(ptr);
}

void __wrap__ZdlPvm(void* ptr, size_t size) {
    if (state.deleting && ptr && ptr == state.impl) {
        assert(state.wrapper);
        state.impl = nullptr;
        std::fprintf(stderr, "delete implementation=%zu\n", size);
    } else if (state.deleting && ptr && ptr == state.wrapper) {
        assert(!state.impl);
        state.wrapper = nullptr;
        std::fprintf(stderr, "delete wrapper=%zu\n", size);
    }
    __real__ZdlPvm(ptr, size);
}

void __wrap_rocksdb_checkpoint_object_destroy(rocksdb_checkpoint_t* cp) {
    assert(state.wrapper == cp && !state.error);
    state.deleting = true;
    __real_rocksdb_checkpoint_object_destroy(cp);
    state.deleting = false;
    assert(!state.impl && !state.wrapper);
}
}
