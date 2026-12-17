/* ABI stand-in for the tikv-jemalloc-sys entry points. Linked as a shared object only so that
   allocator calls stay GOT-indirect as in #115. The harness binary is never run. */
typedef unsigned long size_t;
void *malloc(size_t n);
void free(void *p);
void *realloc(void *p, size_t n);
void *_rjem_malloc(size_t n) { return malloc(n); }
void *_rjem_mallocx(size_t n, int f) { (void)f; return malloc(n); }
void _rjem_sdallocx(void *p, size_t n, int f) { (void)n; (void)f; free(p); }
void *_rjem_rallocx(void *p, size_t n, int f) { (void)f; return realloc(p, n); }
