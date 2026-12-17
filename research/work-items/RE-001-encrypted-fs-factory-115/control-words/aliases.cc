// RE-001 #3906. No RocksDB, filesystem or node calls.
#include <cassert>
#include <cstdio>
#include <memory>

struct Slot {
    std::shared_ptr<int> owner;
    int object = 1;
    std::shared_ptr<int> alias;

    explicit Slot(unsigned bits)
        : owner(bits & 2u ? std::make_shared<int>() : std::shared_ptr<int>()),
          alias(owner, bits & 1u ? &object : nullptr) {
        assert(static_cast<bool>(alias) == static_cast<bool>(bits & 1u));
        assert(alias.use_count() == (bits & 2u ? 2 : 0));
    }

    bool release() {
        long before = owner.use_count();
        alias.reset();
        return owner.use_count() + 1 == before;
    }
};

int main() {
    for (unsigned bits = 0; bits < 16; ++bits) {
        Slot fs(bits & 3u), cipher(bits >> 2);
        bool first = cipher.release();
        bool second = fs.release();
        std::printf("%02u %d %d\n", bits, first, second);
    }
}
