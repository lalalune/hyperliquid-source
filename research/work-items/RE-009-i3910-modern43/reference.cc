// MIT. Local reference only, built twice with the unmodified public libraries.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>
#include <zstd.h>
#include <zstd_errors.h>

static void need(bool condition) { if (!condition) std::abort(); }

int main() {
    std::fprintf(stderr, "Zstandard %s\n", ZSTD_versionString());
    auto encoder = ZSTD_createCCtx();
    auto decoder = ZSTD_createDCtx();
    need(encoder && decoder);
    unsigned h[5];
    while (std::fread(h, sizeof(h), 1, stdin)) {
        unsigned mode = h[0], n = h[1], limit = h[2], flags = h[3], window = h[4];
        need(n <= (8U << 20) && limit <= (8U << 20));
        std::vector<unsigned char> src(n+1), dst(limit+1);
        need(std::fread(src.data(), 1, n, stdin) == n);
        size_t size;
        if (mode == 0) {
            size = ZSTD_decompress_usingDict(decoder, dst.data(), limit, src.data(), n, nullptr, 0);
        } else {
            auto set = [&](ZSTD_cParameter p, int v) {
                need(!ZSTD_isError(ZSTD_CCtx_setParameter(encoder, p, v)));
            };
            need(!ZSTD_isError(ZSTD_CCtx_reset(encoder, ZSTD_reset_session_and_parameters)));
            set(ZSTD_c_compressionLevel, static_cast<int>(mode)-10);
            set(ZSTD_c_checksumFlag, flags & 1);
            set(ZSTD_c_contentSizeFlag, (flags >> 1) & 1);
            if (window) set(ZSTD_c_windowLog, window);
            size = ZSTD_compress2(encoder, dst.data(), limit, src.data(), n);
            need(!ZSTD_isError(size));
        }
        unsigned error = ZSTD_getErrorCode(size);
        unsigned bytes = error ? 0 : static_cast<unsigned>(size);
        need(std::fwrite(&error, sizeof(error), 1, stdout) == 1);
        need(std::fwrite(&bytes, sizeof(bytes), 1, stdout) == 1);
        need(std::fwrite(dst.data(), 1, bytes, stdout) == bytes);
        std::fflush(stdout);
    }
    ZSTD_freeDCtx(decoder);
    ZSTD_freeCCtx(encoder);
}
