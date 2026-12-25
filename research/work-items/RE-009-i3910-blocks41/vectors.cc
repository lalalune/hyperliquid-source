// MIT. Stream deterministic valid raw blocks. No RocksDB or node invocation.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include "lz4.h"
#include "lz4hc.h"

static void word(uint32_t n) {
  if (std::fwrite(&n, sizeof n, 1, stdout) != 1) std::abort();
}

int main() {
  std::fprintf(stderr, "LZ4 %s\n", LZ4_versionString());
  std::vector<int> sizes;
  for (int n=0; n<=65; ++n) sizes.push_back(n);
  for (int n : {126,127,128,129,254,255,256,269,270,271,511,512,513,
       1023,1024,16383,16384,16385,32768,65534,65535,65536,65537,131072})
    sizes.push_back(n);
  uint32_t seed = 3910;
  for (int size : sizes) {
    std::string data(size, 0);
    for (unsigned period : {1,2,3,5,8,15,31,255,256,513,4096,65535,131072}) {
      for (unsigned j=0; j<data.size(); ++j) {
        seed = seed * 1664525u + 1013904223u;
        data[j] = j < period ? char(seed >> 24) : data[j-period];
      }
      for (int tag : {4, 5}) {
        std::string buf(LZ4_compressBound(size), 0);
        int n = tag == 4 ? LZ4_compress_default(data.data(), buf.data(), size, buf.size())
                         : LZ4_compress_HC(data.data(), buf.data(), size, buf.size(), 9);
        std::string check(size, 0);
        if (n < 1 || LZ4_decompress_safe(buf.data(), check.data(), n, size) != size ||
            data != check) std::abort();
        word(tag); word(size); word(n);
        if (std::fwrite(buf.data(), 1, n, stdout) != unsigned(n) ||
            std::fwrite(data.data(), 1, size, stdout) != unsigned(size)) std::abort();
      }
    }
  }
  word(0);
  return 0;
}
