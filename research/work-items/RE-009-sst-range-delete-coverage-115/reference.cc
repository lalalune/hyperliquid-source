#include "db/range_tombstone_fragmenter.h"
#include "util/vector_iterator.h"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "rocksdb/slice.h"
#include "rocksdb/status.h"

static void need(bool ok) { if (!ok) std::exit(1); }

int main(){
  using namespace rocksdb;
  InternalKeyComparator cmp(BytewiseComparator());
  std::vector<std::string> keys,values;
  for(auto r : {RangeTombstone("a","e",4),RangeTombstone("c","g",8)}) {
    auto pair=r.Serialize();keys.push_back(pair.first.Encode().ToString());values.push_back(pair.second.ToString());
  }
  auto source=std::make_unique<VectorIterator>(keys,values,&cmp);
  FragmentedRangeTombstoneList list(std::move(source),cmp);
  for(uint64_t snapshot : {3,4,7,8}) {
    FragmentedRangeTombstoneIterator it(&list,cmp,snapshot); std::cout<<"snapshot="<<snapshot;
    for(const char* key : {"a","c","e","g"}) {
      uint64_t expected=(key[0]>='c'&&key[0]<'g'&&snapshot>=8)?8:((key[0]>='a'&&key[0]<'e'&&snapshot>=4)?4:0);
      auto found=it.MaxCoveringTombstoneSeqnum(key);need(found==expected);std::cout<<" "<<key<<":"<<found;
    }
    std::cout<<"\n";
  }
}
