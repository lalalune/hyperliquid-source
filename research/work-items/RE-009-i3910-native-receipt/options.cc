// RE-009 #3910. Measure the linked, licensed RocksDB dependency used by
// the Rust receiver. No calls into the captured node or external data.
#include <cstdint>
#include <cstdio>
#include <rocksdb/options.h>
#include <rocksdb/version.h>

int main() {
    rocksdb::Options opts;
    std::printf("rocksdb %u.%u.%u sizeof(Options)=%zu\n",
                ROCKSDB_MAJOR, ROCKSDB_MINOR, ROCKSDB_PATCH, sizeof(opts));

    // Set distinguishable inputs even for fields already equal by default.
    opts.create_if_missing = true;
    opts.disable_auto_compactions = false;
    opts.max_write_buffer_number = 1;
    opts.min_write_buffer_number_to_merge = 3;
    opts.num_levels = 5;
    opts.level0_file_num_compaction_trigger = 4;
    opts.level0_slowdown_writes_trigger = 5;
    opts.level0_stop_writes_trigger = 6;
    opts.soft_pending_compaction_bytes_limit = 123;
    opts.hard_pending_compaction_bytes_limit = 456;
    opts.max_background_flushes = 3;
    opts.max_background_compactions = 1;
    opts.max_compaction_bytes = 55;
    opts.target_file_size_base = 777;
    if (opts.PrepareForBulkLoad() != &opts)
        return 1;

    auto print = [&](const char* name, const auto& value) {
        const auto offset = reinterpret_cast<std::uintptr_t>(&value)
                          - reinterpret_cast<std::uintptr_t>(&opts);
        std::printf("%04zx %zu %llu %s\n", static_cast<std::size_t>(offset),
                    sizeof(value), static_cast<unsigned long long>(value), name);
    };
#define FIELD(name) print(#name, opts.name)
    FIELD(create_if_missing);
    FIELD(max_background_compactions);
    FIELD(max_background_flushes);
    FIELD(max_write_buffer_number);
    FIELD(min_write_buffer_number_to_merge);
    FIELD(num_levels);
    FIELD(level0_file_num_compaction_trigger);
    FIELD(level0_slowdown_writes_trigger);
    FIELD(target_file_size_base);
    FIELD(max_compaction_bytes);
    FIELD(soft_pending_compaction_bytes_limit);
    FIELD(hard_pending_compaction_bytes_limit);
    FIELD(level0_stop_writes_trigger);
    FIELD(disable_auto_compactions);
#undef FIELD
}
