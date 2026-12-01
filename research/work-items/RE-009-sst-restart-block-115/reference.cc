#include "table/block_based/block_builder.h"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "rocksdb/slice.h"
#include "rocksdb/status.h"

static std::string hex(rocksdb::Slice s) { return s.ToString(true); }

int main() {
  using namespace rocksdb;
  for(int interval : {1,2,4}) {
    BlockBuilder builder(interval);
    for(const char* key : {"apple","apply","banana","band"}) builder.Add(key,Slice(key,1));
    Slice bytes=builder.Finish();
    std::cout<<"interval="<<interval<<" wire="<<hex(bytes)<<"\n";
  }
  BlockBuilder empty(2); std::cout<<"empty wire="<<hex(empty.Finish())<<"\n";
}
