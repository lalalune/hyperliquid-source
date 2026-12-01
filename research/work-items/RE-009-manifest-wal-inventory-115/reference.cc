#include "db/wal_edit.h"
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
  WalSet set;
  for (auto event : {WalAddition(41), WalAddition(41,WalMetadata(300)), WalAddition(42,WalMetadata(0))}) {
    std::string b; event.EncodeTo(&b);
    WalAddition decoded; Slice bytes(b); need(decoded.DecodeFrom(&bytes).ok() && bytes.empty());
    need(set.AddWal(decoded).ok());
    auto m=decoded.GetMetadata();
    std::cout<<"wal="<<decoded.GetLogNumber()<<" synchronized="<<m.HasSyncedSize()<<" wire="<<hex(b)<<"\n";
  }
  std::string b; WalDeletion(42).EncodeTo(&b);
  WalDeletion cut; Slice in(b); need(cut.DecodeFrom(&in).ok() && in.empty());
  need(set.DeleteWalsBefore(cut.GetLogNumber()).ok());
  need(set.GetWals().count(41)==0 && set.GetWals().count(42)==1 && set.GetMinWalNumberToKeep()==42);
  std::cout<<"floor=42 retained=42 wire="<<hex(b)<<"\n";
}
