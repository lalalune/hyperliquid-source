/* MIT. ABI only. No attempt to reproduce jemalloc internals. */
#include <stdint.h>
#include <stdlib.h>

void *_rjem_malloc(size_t length) {
    return malloc(length);
}

void *_rjem_mallocx(size_t length, int flags) {
    if (flags < 0 || (unsigned)flags >= sizeof(size_t) * 8) return NULL;
    size_t alignment = (size_t)1 << flags;
    if (alignment <= sizeof(void *)) return malloc(length);
    void *result = NULL;
    if (posix_memalign(&result, alignment, length)) return NULL;
    return result;
}

void _rjem_sdallocx(void *pointer, size_t length, int flags) {
    (void)length;
    (void)flags;
    free(pointer);
}
