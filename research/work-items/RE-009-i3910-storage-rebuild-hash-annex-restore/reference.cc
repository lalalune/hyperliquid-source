// MIT harness; links unchanged Apache-2.0 RocksDB sources retained in vendor/.
#include <iostream>
#include <iomanip>
#include "table/block_based/data_block_hash_index.h"
#include "util/hash.h"
using namespace ROCKSDB_NAMESPACE;
std::string key(unsigned i) {
  std::string s;
  for (unsigned j=0;j<i%37;j++) s.push_back(char((i*73+j*131)^0xa5));
  return s;
}
int main() {
  const double ratios[]={0.75,1.0,0.0,-1.0,0.1,2.0,256.0};
  for(unsigned c=0;c<84;c++) {
    DataBlockHashIndexBuilder b; b.Initialize(ratios[c%7]);
    unsigned n=(c/7)*13;
    for(unsigned i=0;i<n;i++) b.Add(Slice(key(i)),(i*17)%254);
    std::string out="prefix"; b.Finish(out);
    std::cout << c << ' ';
    for(unsigned char x:out) std::cout<<std::hex<<std::setw(2)<<std::setfill('0')<<unsigned(x);
    std::cout<<' ';
    DataBlockHashIndex view; uint16_t offset; view.Initialize(out.data(),out.size(),&offset);
    for(unsigned i=0;i<n+10;i++) {
      if(i) std::cout<<',';
      std::cout<<std::hex<<Hash(key(i).data(),key(i).size(),0x18d)<<':'<<unsigned(view.Lookup(out.data(),offset,Slice(key(i))));
    }
    std::cout<<std::dec<<'\n';
  }
}
