// MIT. Build and read only synthetic, single-file tables. No database is opened.
#include <algorithm>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>
#include "db/dbformat.h"
#include "db/snapshot_impl.h"
#include "db/table_cache.h"
#include "db/version_edit.h"
#include "file/random_access_file_reader.h"
#include "file/writable_file_writer.h"
#include "options/cf_options.h"
#include "rocksdb/cache.h"
#include "rocksdb/table.h"
#include "table/block_based/block.h"
#include "table/block_based/reader_common.h"
#include "table/get_context.h"
#include "table/sst_file_writer_collectors.h"
#include "table/table_builder.h"
#include "table/table_reader.h"
#include "table/unique_id_impl.h"

using namespace ROCKSDB_NAMESPACE;
using std::string;
using std::vector;
using std::to_string;
using std::cout;

static void need(bool ok,const string& s) {
  if(!ok) { std::cerr<<"Failure "<<s<<'\n';std::exit(2); }
}
static void check(const Status& s) { need(s.ok(),s.ToString()); }
static string hex(const Slice& s) { return s.empty()?"-":s.ToString(true); }
static string decimal(SequenceNumber n) { return n==kDisableGlobalSequenceNumber?"-":to_string(n); }
static std::ofstream files("fixtures.txt"),queries("lookups.txt"),rows("rows.txt");

// Observe keys crossing the real TableReader -> GetContext boundary.
struct Seen {
  int type=-1;
  SequenceNumber seq=kMaxSequenceNumber;
  unsigned calls=0;
};
static thread_local Seen* observer;
extern "C" bool __real__ZN7rocksdb10GetContext9SaveValueERKNS_17ParsedInternalKeyERKNS_5SliceEPbPNS_9CleanableE(
    GetContext*,const ParsedInternalKey&,const Slice&,bool*,Cleanable*);
extern "C" bool __wrap__ZN7rocksdb10GetContext9SaveValueERKNS_17ParsedInternalKeyERKNS_5SliceEPbPNS_9CleanableE(
    GetContext* ctx,const ParsedInternalKey& key,const Slice& v,bool* matched,Cleanable* p) {
  bool next=__real__ZN7rocksdb10GetContext9SaveValueERKNS_17ParsedInternalKeyERKNS_5SliceEPbPNS_9CleanableE(
      ctx,key,v,matched,p);
  if(observer) {
    ++observer->calls;
    if(*matched) {
      need(observer->type<0 && !next,"one selected plain point");
      observer->type=key.type;
      observer->seq=key.sequence;
    }
  }
  return next;
}

struct Input final:FSRandomAccessFile {
  const string& bytes;
  mutable vector<std::pair<uint64_t,size_t>> reads;
  explicit Input(const string& b):bytes(b){}
  IOStatus Read(uint64_t off,size_t n,const IOOptions&,Slice* result,char* scratch,IODebugContext*) const override {
    if(off>bytes.size()) return IOStatus::IOError("bounds");
    n=std::min(bytes.size()-off,n);
    reads.push_back({off,n});
    std::memcpy(scratch,bytes.data()+off,n);
    *result=Slice(scratch,n);
    return IOStatus::OK();
  }
};
struct Row {
  string key;
  SequenceNumber seq;
  ValueType type;
  string value;
};
static string val(char c) {return string(27,c)+string("\0\200",2);}
static vector<Row> points(bool external) {
  if(external) return {
    {"a",0,kTypeValue,"A"},{"b",0,kTypeValue,"B"},{"c",0,kTypeDeletion,""},
    {"d",0,kTypeValue,"D"},{"z",0,kTypeValue,""}};
  return {
    {"a",31,kTypeValue,val('A')},{"b",22,kTypeValue,val('w')},{"b",19,kTypeDeletion,""},
    {"b",14,kTypeValue,val('q')},{"b",8,kTypeSingleDeletion,""},{"b",5,kTypeValue,val('e')},
    {"b",3,kTypeValue,val('c')},{"b",1,kTypeValue,val('a')},
    {string("b\0",2),12,kTypeValue,val('N')},{"c",13,kTypeValue,val('C')},
    {"c",2,kTypeDeletion,""},{"d",17,kTypeValue,"D"},{"d",4,kTypeValue,val('d')},
    {"e",6,kTypeValue,""},{"g",7,kTypeDeletion,""},{"z",0,kTypeValue,"zero"},
    {string(1,char(0x80)),9,kTypeValue,"high"}};
}
static vector<Row> ranges(bool external) {
  if(external) return {{"a",0,kTypeRangeDeletion,"d"}};
  return {{"b",10,kTypeRangeDeletion,"d"},{"c",16,kTypeRangeDeletion,"e"},
          {"e",33,kTypeRangeDeletion,"g"}};
}

struct Result {
  string state,seq,type,value,reads;
  SequenceNumber cover;
  unsigned calls;
  bool same(const Result& rhs) const {
    return state==rhs.state && seq==rhs.seq && type==rhs.type &&
           value==rhs.value && reads==rhs.reads && cover==rhs.cover && calls==rhs.calls;
  }
};
static void run(const string& id,unsigned version,size_t block_size,SequenceNumber global,
                SequenceNumber stored,bool dels) {
  bool external=global!=kDisableGlobalSequenceNumber;
  auto pt=points(external),rg=dels?ranges(external):vector<Row>{};
  string file=id+".sst",cf="default",session=EncodeSessionId(0x115,115);
  Options options;
  options.db_host_id="synthetic-sst-host-000115";
  options.compression=kNoCompression;
  BlockBasedTableOptions table;
  table.format_version=version;
  table.checksum=ChecksumType(std::max(1u,std::min(version,4u)));
  table.enable_index_compression=false;
  table.block_size=block_size;
  table.no_block_cache=true;
  options.table_factory.reset(NewBlockBasedTableFactory(table));
  ImmutableOptions imm(options);
  MutableCFOptions mut{ColumnFamilyOptions(options)};
  EnvOptions env(options);
  FileOptions opts(env);
  IntTblPropCollectorFactories collectors;
  if(external) collectors.emplace_back(new SstFileWriterPropertiesCollectorFactory(2,stored));
  TableBuilderOptions build(imm,mut,imm.internal_comparator,&collectors,kNoCompression,
      mut.compression_opts,0,cf,-1,false,TableFileCreationReason::kMisc,0,0,
      "synthetic-visibility-115",session,0,115);
  {
    std::unique_ptr<FSWritableFile> f;
    check(imm.env->GetFileSystem()->NewWritableFile(file,opts,&f,nullptr));
    WritableFileWriter out(std::move(f),file,opts,imm.clock);
    std::unique_ptr<TableBuilder> b(options.table_factory->NewTableBuilder(build,&out));
    need(b!=nullptr,"table builder");
    for(const auto* group:{&pt,&rg})for(const auto& row:*group) {
      InternalKey ik(row.key,row.seq,row.type);
      b->Add(ik.Encode(),row.value);
      check(b->status());
      rows<<"row "<<id<<" "<<hex(row.key)<<" "<<row.seq<<" "<<int(row.type)<<" "<<hex(row.value)<<'\n';
    }
    check(b->Finish());
    check(out.Close());
  }
  std::ifstream f(file,std::ios::binary);
  string data((std::istreambuf_iterator<char>(f)),{});
  need(data.size()>400 && data.size()<8192,"table size");
  Footer footer;
  check(footer.DecodeFrom(data,0));
  need(footer.format_version()==version && footer.checksum_type()==table.checksum,"footer");
  const auto& h=footer.index_handle();
  TableReaderOptions to(imm,mut.prefix_extractor,env,imm.internal_comparator);
  to.largest_seqno=external && !stored ? global:kMaxSequenceNumber;
  auto input=std::make_unique<Input>(data);
  auto file_reads=input.get();
  auto r=std::make_unique<RandomAccessFileReader>(std::move(input),file);
  std::unique_ptr<TableReader> tr;
  check(options.table_factory->NewTableReader(to,std::move(r),data.size(),&tr));
  auto props=tr->GetTableProperties();
  need(props && props->db_session_id==session && props->db_host_id==options.db_host_id &&
       props->db_id=="synthetic-visibility-115","identities");
  need(props->num_entries==pt.size()+rg.size() && props->num_range_deletions==rg.size(),
       "row counts");
  files<<"sst "<<id<<" "<<version<<" "<<unsigned(table.checksum)<<" "<<decimal(global)<<" "
       <<pt.size()<<" "<<rg.size()<<" "<<hex(data)<<'\n';
  auto cache=NewLRUCache(1<<16);
  TableCache tables(imm,&opts,cache.get(),nullptr,nullptr,session);
  FileMetaData meta;
  meta.fd=FileDescriptor(115,0,data.size());
  meta.fd.table_reader=tr.get();
  unsigned hits=0,deleted=0,miss=0,covered=0,seen=0,multiple=0;
  std::set<string> keys{"","a","b",string("b\0",2),"bb","c","d","e","f","g","z",
                        string(1,char(0x80)),string(1,char(0xff))};
  auto probe=[&](const string& key,SequenceNumber version,int mode)->Result {
    LookupKey needle(key,version);
    ReadOptions ro;
    SnapshotImpl snap{};
    snap.number_=version;
    ro.snapshot=&snap;
    ro.fill_cache=false;
    ro.verify_checksums=true;
    ro.ignore_range_deletions=mode==2;
    PinnableSlice value;
    SequenceNumber cover=0,seq=0;
    Slice k(key);
    GetContext ctx(options.comparator,nullptr,nullptr,nullptr,GetContext::kNotFound,k,&value,
                   nullptr,nullptr,nullptr,true,&cover,imm.clock,&seq);
    file_reads->reads.clear();
    Seen saved;
    observer=&saved;
    Status s=mode ? tables.Get(ro,imm.internal_comparator,meta,needle.internal_key(),&ctx)
                  : tr->Get(ro,needle.internal_key(),&ctx,nullptr,false);
    observer=nullptr;
    check(s);
    string offsets;
    for(auto [off,len]:file_reads->reads) if(off<h.offset()) {
      need(off+len<=h.offset() && len>=5,"data extent");
      if(!offsets.empty()) offsets+=",";
      offsets+=to_string(off);
    }
    string state=ctx.State()==GetContext::kFound?"hit":ctx.State()==GetContext::kDeleted?"deleted":
                 ctx.State()==GetContext::kNotFound?"miss":"bad";
    need(state!="bad" && (saved.type<0)==(state=="miss"),"plain state");
    need(seq==(saved.type<0?kMaxSequenceNumber:std::max(saved.seq,cover)),"reported seq");
    return {state,saved.type<0?"-":to_string(seq),saved.type<0?"-":to_string(saved.type),
            hex(value),offsets.empty()?"-":offsets,cover,saved.calls};
  };
  for(const auto& key:keys) {
    std::set<SequenceNumber> snapshots{0,kMaxSequenceNumber};
    auto include=[&](SequenceNumber n) {snapshots.insert(n);if(n)snapshots.insert(n-1);};
    for(const auto& row:pt)if(row.key==key)include(external?global:row.seq);
    for(const auto& row:rg)if(row.key<=key && key<row.value)include(external?global:row.seq);
    for(auto sn:snapshots) {
      auto plain=probe(key,sn,0),aware=probe(key,sn,1),ignore=probe(key,sn,2);
      need(plain.same(ignore) && !plain.cover && plain.type==aware.type &&
           plain.reads==aware.reads,"cache comparison");
      hits+=aware.state=="hit";
      deleted+=aware.state=="deleted";
      miss+=aware.state=="miss";
      covered+=aware.cover>0;
      seen+=plain.calls;
      multiple+=plain.reads.find(',')!=string::npos;
      queries<<"query "<<id<<" "<<hex(key)<<" "<<sn<<" "<<plain.state<<" "<<plain.seq<<" "
             <<plain.type<<" "<<plain.value<<" "<<aware.cover<<" "<<aware.state<<" "<<aware.seq
             <<" "<<aware.value<<" "<<plain.reads<<'\n';
    }
  }
  cout<<id<<" bytes "<<data.size()<<" data "<<props->num_data_blocks<<" internal "<<!props->index_key_is_user_key
      <<" global "<<decimal(global)<<" stored "<<decimal(stored)<<" largest "<<to.largest_seqno
      <<" hit "<<hits<<" deleted "<<deleted<<" miss "<<miss<<" cover "<<covered
      <<" saves "<<seen<<" multiple "<<multiple<<'\n';
}
int main() {
  need(kTypeValue==1 && kTypeDeletion==0 && kTypeSingleDeletion==7 && kTypeRangeDeletion==15 &&
       unsigned(kValueTypeForSeek)==22,"value types");
  for(unsigned i=0;i<=5;i++)
    run("split"+to_string(i),i,42,kDisableGlobalSequenceNumber,kDisableGlobalSequenceNumber,true);
  run("packed",5,4096,kDisableGlobalSequenceNumber,kDisableGlobalSequenceNumber,true);
  run("points",5,107,kDisableGlobalSequenceNumber,kDisableGlobalSequenceNumber,false);
  run("global",5,20,17,17,true);
  run("old-global",2,20,17,17,true);
  run("assigned",5,20,41,0,true);
  run("zero",5,20,0,0,true);
  need(files && rows && queries,"fixture outputs");
}
