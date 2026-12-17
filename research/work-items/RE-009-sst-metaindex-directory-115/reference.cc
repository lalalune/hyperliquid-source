#include "table/meta_blocks.h"
#include "table/block_based/block.h"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "rocksdb/slice.h"
#include "rocksdb/status.h"

static void need(bool ok) { if (!ok) std::exit(1); }

int main(){
  using namespace rocksdb;
  MetaIndexBuilder directory;
  directory.Add(kRangeDelBlockName,BlockHandle(700,36));
  directory.Add(kPropertiesBlockName,BlockHandle(300,19));
  directory.Add(kCompressionDictBlockName,BlockHandle(511,128));
  auto bytes=directory.Finish(); Block block{BlockContents(bytes)};
  std::unique_ptr<MetaBlockIter> it(block.NewMetaIterator());
  size_t count=0; for(it->SeekToFirst();it->Valid();it->Next()){
    BlockHandle h; auto v=it->value(); need(h.DecodeFrom(&v).ok() && v.empty());
    std::cout<<it->key().ToString()<<" "<<h.offset()<<":"<<h.size()<<"\n";++count;
  }
  need(count==3 && it->status().ok());
  BlockHandle h; need(FindMetaBlock(it.get(),kPropertiesBlockName,&h).ok() && h.offset()==300 && h.size()==19);
  need(!FindMetaBlock(it.get(),"rocksdb.propertiez",&h).ok()); std::cout<<"unknown-name=rejected\n";
}
