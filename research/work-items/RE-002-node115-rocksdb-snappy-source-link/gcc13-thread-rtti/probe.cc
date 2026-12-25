#include <thread>
#include <functional>
std::thread spawn(std::function<void()> f) { return std::thread(std::move(f)); }
