#include <vector>
#include <mutex>
#include <set>
struct Range {
    std::vector<unsigned long> fragments, sequences, timestamps;
    std::once_flag flag;
    std::set<unsigned long> keys;
    void populate();
    bool contains(unsigned long, unsigned long);
};
bool Range::contains(unsigned long first, unsigned long last) {
    std::call_once(flag, [this] { populate(); });
    auto it = keys.lower_bound(first);
    return it != keys.end() && *it <= last;
}
