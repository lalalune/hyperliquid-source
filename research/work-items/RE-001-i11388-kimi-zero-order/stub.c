/* Link-only allocator stubs. The generated probe is never executed. */
#include <stddef.h>
#include <stdint.h>
void release(uint8_t *p, size_t n, size_t flags) {
    (void)p; (void)n; (void)flags;
}
uint8_t *allocate(size_t n) {
    (void)n;
    return (uint8_t *)0;
}
