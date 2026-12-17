#include <string>
#include <utility>

// Compile only. These are properties of the host libstdc++ headers.
constexpr bool check_moves() {
    std::string a(10, 'a'), b(6, 'b');
    auto x = std::move(a) + std::move(b);
    if (x.size() != 16 || x.capacity() != 30) return false;

    std::string t(24, 'x');
    t.resize(2);
    if (t.capacity() != 24) return false;
    auto again = std::move(x) + std::move(t);
    if (again.size() != 18 || again.capacity() != 30) return false;

    std::string c(20, 'c'), d(1, 'd');
    if (c.capacity() != 20) return false;
    auto y = std::move(c) + std::move(d);
    if (y.size() != 21 || y.capacity() != 40) return false;

    std::string m(64, 'a'), n("cd");
    m.resize(2);
    auto z = std::move(m) + std::move(n);
    if (z.size() != 4 || z.capacity() != 64) return false;

    std::string small("abc");
    auto copy = std::move(small) + std::string("def");
    return copy == "abcdef" && small.empty();
}

static_assert(check_moves());
