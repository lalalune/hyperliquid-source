// MIT. Separate native process for one-shot dictionary encoding and decoding.
#include <cstdio>
#include <cstdlib>
#include <vector>
#include <zstd.h>
#include <zstd_errors.h>

static void ensure(bool ok) { if (!ok) std::abort(); }
static void success(size_t r) { ensure(!ZSTD_isError(r)); }

int main() {
    std::fprintf(stderr, "one-shot Zstandard %s\n", ZSTD_versionString());
    ZSTD_CCtx *cc = ZSTD_createCCtx();
    ZSTD_DCtx *dc = ZSTD_createDCtx();
    ensure(cc && dc);
    unsigned h[6];
    while (std::fread(h, sizeof(h), 1, stdin)) {
        const auto size = h[0], bound = h[1], dsize = h[2], mode = h[3], flags = h[4], window = h[5];
        ensure(size <= (8u<<20) && bound <= (8u<<20) && dsize <= (8u<<20));
        std::vector<unsigned char> src(size+1), dst(bound+1), dict(dsize+1);
        ensure(std::fread(src.data(), 1, size, stdin) == size);
        ensure(std::fread(dict.data(), 1, dsize, stdin) == dsize);
        const void *ptr = dsize ? dict.data() : nullptr;
        size_t r;
        if (mode == 0) {
            r = ZSTD_decompress_usingDict(dc, dst.data(), bound, src.data(), size, ptr, dsize);
        } else {
            success(ZSTD_CCtx_reset(cc, ZSTD_reset_session_and_parameters));
            success(ZSTD_CCtx_setParameter(cc, ZSTD_c_compressionLevel, int(mode)-10));
            success(ZSTD_CCtx_setParameter(cc, ZSTD_c_checksumFlag, flags & 1));
            success(ZSTD_CCtx_setParameter(cc, ZSTD_c_contentSizeFlag, (flags >> 1) & 1));
            if (window) success(ZSTD_CCtx_setParameter(cc, ZSTD_c_windowLog, window));
            success(ZSTD_CCtx_loadDictionary(cc, ptr, dsize));
            r = ZSTD_compress2(cc, dst.data(), bound, src.data(), size);
            success(r);
        }
        unsigned response[2] = {unsigned(ZSTD_getErrorCode(r)), ZSTD_isError(r) ? 0u : unsigned(r)};
        ensure(std::fwrite(response, sizeof(response), 1, stdout) == 1);
        ensure(std::fwrite(dst.data(), 1, response[1], stdout) == response[1]);
        std::fflush(stdout);
    }
    success(ZSTD_freeCCtx(cc));
    success(ZSTD_freeDCtx(dc));
}
