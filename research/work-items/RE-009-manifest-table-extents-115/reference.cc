#include "db/version_edit.h"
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
  VersionEdit edit;
  InternalKey start("aa",32,kTypeValue), end("zz",41,kTypeDeletion);
  edit.AddFile(3,302,2,16387,start,end,32,41,true,Temperature::kUnknown,0,1700,1750,9,"crc","method",{0,0},420);
  edit.DeleteFile(1,299);
  std::string wire; need(edit.EncodeTo(&wire));
  VersionEdit r; need(r.DecodeFrom(wire).ok() && r.GetNewFiles().size()==1 && r.GetDeletedFiles().count({1,299})==1);
  auto& [level,f]=r.GetNewFiles().front();
  need(level==3 && f.fd.GetNumber()==302 && f.fd.GetPathId()==2 && f.fd.GetFileSize()==16387);
  need(f.fd.smallest_seqno==32 && f.fd.largest_seqno==41 && f.smallest.Encode()==start.Encode() && f.largest.Encode()==end.Encode());
  need(f.file_checksum=="crc" && f.file_checksum_func_name=="method" && f.compensated_range_deletion_size==420);
  std::cout<<"level="<<level<<" file="<<f.fd.GetNumber()<<" path="<<f.fd.GetPathId()<<" size="<<f.fd.GetFileSize()<<" sequence=32..41 range_bytes=420\n";
  std::cout<<"wire="<<hex(wire)<<"\n";
}
