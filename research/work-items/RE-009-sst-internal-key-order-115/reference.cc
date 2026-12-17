#include "db/lookup_key.h"
#include "db/dbformat.h"
#include "rocksdb/comparator.h"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "rocksdb/slice.h"
#include "rocksdb/status.h"

static void need(bool ok) { if (!ok) std::exit(1); }

static std::string hex(rocksdb::Slice s) { return s.ToString(true); }

int main() {
  using namespace rocksdb;
  InternalKeyComparator cmp(BytewiseComparator());
  InternalKey newer("a",300,kTypeValue), older("a",7,kTypeValue), tomb("a",7,kTypeDeletion), next("b",1,kTypeValue);
  std::vector<InternalKey*> keys{&newer,&older,&tomb,&next};
  for(size_t i=0;i<keys.size();++i) {
    ParsedInternalKey p;
    need(ParseInternalKey(keys[i]->Encode(),&p,false).ok());
    if(i) need(cmp.Compare(keys[i-1]->Encode(),keys[i]->Encode())<0);
    std::cout<<p.user_key.ToString()<<" sequence="<<p.sequence<<" type="<<unsigned(p.type)<<" wire="<<hex(keys[i]->Encode())<<"\n";
  }
  LookupKey seek("a",7); need(cmp.Compare(newer.Encode(),seek.internal_key())<0);
  need(cmp.Compare(seek.internal_key(),older.Encode())<=0);
  std::cout<<"snapshot=7 seek="<<hex(seek.internal_key())<<" before-a@7-value\n";
}
