#include "db/pinned_iterators_manager.h"
void destroy(rocksdb::PinnedIteratorsManager* p) { p->~PinnedIteratorsManager(); }
