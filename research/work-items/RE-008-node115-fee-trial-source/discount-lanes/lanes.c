// Independent SSE2 reference for one varying rate and one reserved lane.
// No target code or data is linked. Print words before Rust tests run.
#include <emmintrin.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t word(double x) {
    uint64_t u;
    memcpy(&u, &x, sizeof u);
    return u;
}

int main(void) {
    unsigned csr = _mm_getcsr();
    fprintf(stderr, "MXCSR %#x\n", csr);
    if ((csr & 0xffc0) != 0x1f80) return 1;
    double q;
    uint64_t payload = UINT64_C(0xfff8000000001234);
    memcpy(&q, &payload, sizeof q);
    // current, requested (integer text), selected discount
    const double cases[][3] = {
        {-0.,0,0}, {0.,1,1}, {-0.,1,1}, {0x1p-1074,0,0}, {-0x1p-1074,0,0},
        {q,1,.5}, {q,1,NAN}, {2,1,NAN}, {2,-1,NAN}, {2,0,NAN},
        {1,2,.5}, {0x1.0000000000001p0,2,.5}, {0x1.fffffffffffffp-1,2,.5},
        {0,1,0x1.0000000000001p0}, {0,1,0x1.fffffffffffffp-1},
        {1,1,0x1p-54}, {1,1,0x1.0000000000001p-54},
        {0,2,0x1.fffffffffffffp1023}, {INFINITY,2,-INFINITY},
        {-INFINITY,2,INFINITY}, {q,-1,INFINITY}, {0,-1,-INFINITY}
    };
    __m128d z = _mm_setzero_pd();
    for (size_t i=0; i<sizeof cases/sizeof *cases; ++i) {
        const double *c = cases[i];
        __m128d old = _mm_set_sd(c[0]), req = _mm_set_sd(c[1]);
        __m128d product = _mm_mul_pd(req, _mm_set1_pd(1. - c[2]));
        __m128d pos = _mm_cmplt_pd(z, req);
        __m128d adj = _mm_or_pd(_mm_and_pd(pos, product), _mm_andnot_pd(pos, req));
        __m128d diff = _mm_max_pd(_mm_sub_pd(old, adj), z);
        int improves = _mm_movemask_pd(_mm_cmpneq_pd(diff,z)) & 1;
        __m128d unordered = _mm_cmpunord_pd(adj, adj);
        __m128d active = _mm_or_pd(_mm_and_pd(unordered,old),
                                   _mm_andnot_pd(unordered,_mm_min_pd(old,adj)));
        printf("%016" PRIx64 "\t%.0f\t%016" PRIx64 "\t%d\t%016" PRIx64 "\n",
               word(c[0]), c[1], word(c[2]), improves, word(_mm_cvtsd_f64(active)));
    }
}
