#include "db/version_edit.h"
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
  for(int stage=0;stage<3;++stage) {
    VersionEdit edit;
    edit.SetColumnFamily(260);
    if(stage==0) edit.AddColumnFamily("checkpoint-test");
    if(stage==1) edit.SetLogNumber(301);
    if(stage==2) edit.DropColumnFamily();
    std::string b; need(edit.EncodeTo(&b)); VersionEdit out;
    need(out.DecodeFrom(b).ok() && out.GetColumnFamily()==260);
    need(out.IsColumnFamilyAdd()==(stage==0) && out.IsColumnFamilyDrop()==(stage==2));
    std::string again; need(out.EncodeTo(&again) && again==b);
    std::cout<<"stage="<<stage<<" cf="<<out.GetColumnFamily()<<" manipulation="<<out.IsColumnFamilyManipulation()<<" wire="<<hex(b)<<"\n";
  }
}
