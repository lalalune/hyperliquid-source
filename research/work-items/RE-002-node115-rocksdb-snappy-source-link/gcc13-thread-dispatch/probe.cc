// MIT. Only pointer types are needed to instantiate the dispatch machinery.
#include <thread>
namespace rocksdb {
class ErrorHandler;
class Timer;
class DeleteScheduler;
class SstFileManagerImpl;
class CompactionJob;
struct SubcompactionState;
struct BGThreadMetadata;
}
using namespace rocksdb;
template<class T> std::thread worker(T* self, void (T::*fn)()) {
    return std::thread(fn, self);
}
template std::thread worker(ErrorHandler*, void (ErrorHandler::*)());
template std::thread worker(Timer*, void (Timer::*)());
template std::thread worker(DeleteScheduler*, void (DeleteScheduler::*)());
template std::thread worker(SstFileManagerImpl*, void (SstFileManagerImpl::*)());
std::thread compact(CompactionJob* self, void (CompactionJob::*fn)(SubcompactionState*),
                    SubcompactionState* arg) {
    return std::thread(fn, self, arg);
}
std::thread background(void (*fn)(void*), BGThreadMetadata* arg) {
    return std::thread(fn, arg);
}
