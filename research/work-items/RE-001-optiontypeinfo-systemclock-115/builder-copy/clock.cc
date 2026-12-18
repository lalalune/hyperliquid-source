// Offline probe of the vendored header. No clock calls or process initialization.
#include "rocksdb/utilities/options_type.h"
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

using namespace rocksdb;

struct ClockStub {
    static Status CreateFromString(const ConfigOptions&, const std::string&,
                                   std::shared_ptr<ClockStub>*) {
        std::abort();  // The parse closure must never run in this probe.
    }
};

template <typename T>
static T read(const OptionTypeInfo& info, size_t offset) {
    T field;
    std::memcpy(&field, reinterpret_cast<const unsigned char*>(&info) + offset, sizeof(field));
    return field;
}

int main() {
    static_assert(sizeof(OptionTypeInfo) == 0xb8);
    for (uint32_t flags : {0u, 2u, 0x400u, 0x2000u, 0x2400u, 0xffffffffu}) {
        const auto src = OptionTypeInfo::AsCustomSharedPtr<ClockStub>(
            0, static_cast<OptionVerificationType>(1), static_cast<OptionTypeFlags>(flags));
        const OptionTypeInfo copy(src);
        std::printf("%08x %08x %u %u %08x ", flags, read<uint32_t>(copy, 0),
                    read<uint32_t>(copy, 0xa8), read<uint32_t>(copy, 0xac),
                    read<uint32_t>(copy, 0xb0));
        for (size_t manager = 0x18; manager <= 0x98; manager += 0x20) {
            for (size_t off : {manager, manager + 8}) {
                const auto value = read<std::uintptr_t>(copy, off);
                assert(value == read<std::uintptr_t>(src, off));
                std::putchar(value ? '1' : '0');
            }
        }
        std::putchar('\n');
    }
}
