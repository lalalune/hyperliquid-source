// Offline oracle using the licensed RocksDB status implementation in this checkout.
#include "rocksdb/status.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <utility>

using rocksdb::Slice;
using rocksdb::Status;

static void observe(Status s, size_t n) {
    Status destination;
    const auto *original = s.getState();
    destination = std::move(s);
    assert(s.ok() && !s.getState());
    assert(destination.getState() == original);
    assert(original && original[n] == 0);
    std::printf("%u %u %u %zu ", unsigned(destination.code()), unsigned(destination.subcode()),
                unsigned(destination.severity()), n + 1);
    for (size_t i = 0; i <= n; ++i)
        std::printf("%02x", unsigned(static_cast<unsigned char>(original[i])));
    const Status copy(destination);
    assert(copy.getState() != original);
    assert(copy.code() == destination.code());
    assert(std::strcmp(copy.getState(), original) == 0);
    std::printf(" copy ");
    for (size_t i = 0, len = std::strlen(original); i <= len; ++i)
        std::printf("%02x", unsigned(static_cast<unsigned char>(copy.getState()[i])));
    std::putchar('\n');
}

int main() {
    const Slice message("No trace file to close");
    const Slice stats("stats_iterator not preallocated.");
    observe(Status::IOError(message), message.size());
    observe(Status::InvalidArgument(stats), stats.size());
    const Slice reset("Cannot reset object ");
    observe(Status::NotSupported(reset), reset.size());
    const char bytes[] = {'a', 0, 'b', 'c', 0};
    observe(Status::IOError(message, Slice(bytes, 0)), message.size());
    observe(Status::IOError(message, Slice(bytes, 3)), message.size() + 2 + 3);
    observe(Status::IOError(Slice(bytes, 3)), 3);
    observe(Status::IOError(Slice(bytes + 1, 3)), 3);
    observe(Status::IOError(Slice()), 0);
    observe(Status::InvalidArgument(Slice(), Slice(bytes + 2, 1)), 3);
}
