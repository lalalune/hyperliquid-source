// MIT harness around a replay-extracted, licensed RocksDB parser prefix.
#include <cassert>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include "db/log_format.h"
using namespace rocksdb::log;
struct Slice {
  std::string_view bytes;
  size_t size() const { return bytes.size(); }
  const char* data() const { return bytes.data(); }
  void clear() { bytes = {}; }
  void remove_prefix(size_t n) { bytes.remove_prefix(n); }
};
uint32_t DecodeFixed32(const char* p) {
  uint32_t x=0; for(int i=0;i<4;i++) x |= uint32_t(uint8_t(p[i])) << (8*i); return x;
}
namespace crc32c {
uint32_t Value(const char* p, size_t n) {
  uint32_t table[256];
  for(unsigned i=0;i<256;i++) { uint32_t c=i; for(int j=0;j<8;j++) c=(c>>1)^((c&1)?0x82f63b78:0); table[i]=c; }
  uint32_t c=~0u; for(size_t i=0;i<n;i++) c=table[(c^uint8_t(p[i]))&255]^(c>>8); return ~c;
}
uint32_t Unmask(uint32_t c) { c-=0xa282ead8; return (c<<15)|(c>>17); }
}
struct Reader {
  Slice buffer_; uint64_t log_number_; size_t end_of_buffer_offset_; bool recycled_=false; bool checksum_=true;
  enum { kEof=10, kBadRecord=11, kBadHeader=12, kOldRecord=13, kBadRecordLen=14, kBadRecordChecksum=15 };
  bool ReadMore(size_t* drop, int* code) { *drop=buffer_.size(); *code=buffer_.size()?kBadHeader:kEof; buffer_.clear(); return false; }
  unsigned ReadPhysicalRecord(Slice*, size_t*, uint64_t*);
};
// INSERT_PUBLIC_PREFIX
int main() {
  assert(crc32c::Value("123456789",9)==0xe3069283);
  uint64_t log; std::string hex;
  while(std::cin>>log>>hex) {
    std::string bytes;
    if(hex!="-") for(size_t i=0;i<hex.size();i+=2) bytes.push_back(char(std::stoul(hex.substr(i,2),nullptr,16)));
    Reader r{Slice{bytes},log,bytes.size()}; Slice result; size_t drop=0;
    unsigned code=r.ReadPhysicalRecord(&result,&drop,nullptr);
    std::string out; const char* digits="0123456789abcdef";
    for(unsigned char c: result.bytes) { out+=digits[c>>4]; out+=digits[c&15]; }
    std::cout<<code<<' '<<bytes.size()-r.buffer_.size()<<' '<<(out.empty()?"-":out)<<'\n';
  }
}
