#include "db/write_batch_internal.h"
#include "rocksdb/write_batch.h"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "rocksdb/slice.h"
#include "rocksdb/status.h"

static void need(bool ok) { if (!ok) std::exit(1); }

static std::string hex(rocksdb::Slice s) { return s.ToString(true); }

struct Observed : rocksdb::WriteBatch::Handler {
  std::string ops;
  rocksdb::Status PutCF(uint32_t cf,const rocksdb::Slice& k,const rocksdb::Slice& v) override {ops+="put("+std::to_string(cf)+","+k.ToString()+","+v.ToString()+") ";return rocksdb::Status::OK();}
  rocksdb::Status DeleteCF(uint32_t cf,const rocksdb::Slice& k) override {ops+="del("+std::to_string(cf)+","+k.ToString()+") ";return rocksdb::Status::OK();}
  rocksdb::Status DeleteRangeCF(uint32_t cf,const rocksdb::Slice& a,const rocksdb::Slice& b) override {ops+="range("+std::to_string(cf)+","+a.ToString()+","+b.ToString()+") ";return rocksdb::Status::OK();}
  void LogData(const rocksdb::Slice& data) override {ops+="log("+data.ToString()+") ";}
};
int main(){
  using namespace rocksdb;
  WriteBatch b; WriteBatchInternal::SetSequence(&b,258);
  need(b.Put("alpha","A").ok());need(b.PutLogData("note").ok());need(b.Delete("old").ok());need(b.DeleteRange("p","u").ok());
  WriteBatch restored(b.Data()); Observed seen;need(restored.Iterate(&seen).ok());
  need(WriteBatchInternal::Sequence(&restored)==258 && restored.Count()==3);
  need(seen.ops=="put(0,alpha,A) log(note) del(0,old) range(0,p,u) ");
  std::cout<<"sequence=258 count=3 callbacks=4 "<<seen.ops.substr(0, seen.ops.size()-1)<<"\nwire="<<hex(b.Data())<<"\n";
}
