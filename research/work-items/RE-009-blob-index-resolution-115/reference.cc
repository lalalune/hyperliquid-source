#include "db/blob/blob_index.h"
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
  for (int tag : {0, 1, 2}) {
    std::string s;
    if (tag==0) BlobIndex::EncodeInlinedTTL(&s, 350, Slice("A\0B",3));
    if (tag==1) BlobIndex::EncodeBlob(&s, 300, 511, 128, kNoCompression);
    if (tag==2) BlobIndex::EncodeBlobTTL(&s, 350, 300, 511, 128, kNoCompression);
    BlobIndex index;
    need(index.DecodeFrom(s).ok());
    need(index.HasTTL()==(tag!=1) && index.IsInlined()==(tag==0));
    if (index.HasTTL()) need(index.expiration()==350);
    if (index.IsInlined()) need(index.value()==Slice("A\0B",3));
    else {
      need(index.file_number()==300 && index.offset()==511 && index.size()==128);
      std::string extra=s+"X"; need(index.DecodeFrom(extra).IsCorruption());
    }
    std::cout<<"tag="<<tag<<" bytes="<<hex(s)<<"\n";
  }
}
