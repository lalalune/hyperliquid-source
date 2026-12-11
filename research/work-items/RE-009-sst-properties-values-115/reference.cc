#include "table/meta_blocks.h"
#include "table/block_based/block.h"
#include "util/coding.h"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "rocksdb/slice.h"
#include "rocksdb/status.h"

static void need(bool ok) { if (!ok) std::exit(1); }

static std::string hex(rocksdb::Slice s) { return s.ToString(true); }

int main(){
  using namespace rocksdb;
  PropertyBlockBuilder p;
  p.Add("rocksdb.num.entries",uint64_t(300)); p.Add("app.binary",std::string("A\0Z",3));
  p.Add("rocksdb.data.size",uint64_t(16384));
  auto wire=p.Finish();Block block{BlockContents(wire)};std::unique_ptr<MetaBlockIter> it(block.NewMetaIterator());
  unsigned count=0;
  for(it->SeekToFirst();it->Valid();it->Next()){
    auto key=it->key().ToString(); auto raw=it->value(); std::cout<<key<<" wire="<<hex(raw);
    if(key=="app.binary"){need(raw==Slice("A\0Z",3));}
    else {uint64_t num; need(GetVarint64(&raw,&num) && raw.empty());
          need(num==(key=="rocksdb.num.entries"?300:16384)); std::cout<<" decoded="<<num;}
    std::cout<<"\n";++count;
  }
  need(count==3 && it->status().ok());
}
