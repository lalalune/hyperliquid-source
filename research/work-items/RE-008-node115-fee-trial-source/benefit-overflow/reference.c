// Independent Linux x86-64 reference for the selected lane, default MXCSR.
#include <emmintrin.h>
#include <float.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    if (argc != 2 || (_mm_getcsr() & 0xffc8) != 0x1f80) return 1;
    volatile double discount = DBL_MAX;
    __m128d base = _mm_set1_pd(atoi(argv[1]) ? DBL_MAX : 0.);
    __m128d adjusted = _mm_set1_pd(1. - discount);
    __m128d zero = _mm_setzero_pd();
    __m128d gain = _mm_max_pd(_mm_sub_pd(base, adjusted), zero);
    int mask = _mm_movemask_pd(_mm_cmpneq_pd(gain, zero));
    if (mask != 3 || _mm_cvtsd_f64(adjusted) != -DBL_MAX) return 2;
    unsigned flag = _mm_getcsr() & _MM_EXCEPT_OVERFLOW;
    printf("reference base=%s*MAX mask=%d overflow=%u\n",argv[1],mask,flag);
    return flag != (atoi(argv[1]) ? 8 : 0);
}
