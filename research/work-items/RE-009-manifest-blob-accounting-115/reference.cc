#include "db/blob/blob_file_addition.h"
#include "db/blob/blob_file_garbage.h"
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
  for (bool checksum : {false,true}) {
    BlobFileAddition add(257, 9, 1025, checksum ? "method" : "", checksum ? std::string("a\0b",3) : "");
    BlobFileGarbage garbage(257, 2, 130);
    std::string bytes;
    add.EncodeTo(&bytes); size_t split=bytes.size(); garbage.EncodeTo(&bytes);
    Slice cursor(bytes);
    BlobFileAddition a; BlobFileGarbage g;
    need(a.DecodeFrom(&cursor).ok() && cursor.size()==bytes.size()-split);
    need(g.DecodeFrom(&cursor).ok() && cursor.empty());
    need(a.GetBlobFileNumber()==g.GetBlobFileNumber() && a.GetTotalBlobCount()==9 && g.GetGarbageBlobCount()==2);
    need(a.GetTotalBlobBytes()==1025 && g.GetGarbageBlobBytes()==130 && a.GetChecksumValue()==add.GetChecksumValue());
    std::cout<<"file=257 live_count=7 live_bytes=895 checksum_bytes="<<a.GetChecksumValue().size()<<" split="<<split<<" wire="<<hex(bytes)<<"\n";
  }
}
