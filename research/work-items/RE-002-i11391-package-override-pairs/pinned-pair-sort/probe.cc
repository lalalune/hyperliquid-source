#include <algorithm>
#include <vector>
using Entries = std::vector<std::pair<void*, void(*)(void*)>>;
void reorder(Entries& v) { std::sort(v.begin(), v.end()); }
