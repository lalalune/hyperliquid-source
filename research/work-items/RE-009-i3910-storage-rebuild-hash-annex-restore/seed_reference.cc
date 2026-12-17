#include <cstdio>
#include <cstdint>
#include <string>
#include "util/hash.h"
int main() {
  for (unsigned n=0; n<=257; ++n) {
    std::string key;
    for(unsigned i=0;i<n;++i) key.push_back(char((i*131+n*17)&255));
    for(uint32_t seed: {0u,1u,397u,0x80000000u,0xffffffffu,0xc6a4a793u})
      printf("%u %u %u\n",n,seed,ROCKSDB_NAMESPACE::Hash(key.data(),key.size(),seed));
  }
}
