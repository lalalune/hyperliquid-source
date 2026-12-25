// MIT. Synthetic RocksDB files, public library builds, no node calls.
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include "rocksdb/db.h"
#include "rocksdb/sst_file_reader.h"
#include "rocksdb/sst_file_writer.h"
#include "rocksdb/statistics.h"
#include "rocksdb/table.h"
#include "table/block_based/block.h"
#include "table/block_based/reader_common.h"
#include "table/meta_blocks.h"
#include "table/unique_id_impl.h"
#include "util/compression.h"
#include "lz4.h"
#include "zstd.h"

using namespace ROCKSDB_NAMESPACE;
using std::string;
using std::cout;

static void need(bool v,const string& text) {
  if (!v) {std::cerr<<text<<'\n'; std::exit(2);}
}
static void check(const Status& s) {need(s.ok(),s.ToString());}
static string show(const string& x) {return x.empty()?"-":Slice(x).ToString(true);}
static string filename(unsigned v,unsigned tag,unsigned dict) {
  return std::to_string(v)+"-"+std::to_string(tag)+"-"+std::to_string(dict)+".sst";
}
static unsigned synthetic_id;
static string session;
struct Probe {
  unsigned runs=0,loads=0;
  string dict,frame,logical;
};
static thread_local Probe* observed;
extern "C" {
// Only the synthetic writer session seed is fixed. File bytes come from RocksDB.
string __wrap__ZN7rocksdb6DBImpl19GenerateDbSessionIdB5cxx11EPNS_3EnvE(Env*) {
  session=EncodeSessionId(0x115,++synthetic_id); return session;
}
size_t __real_ZSTD_decompress_usingDict(ZSTD_DCtx*,void*,size_t,const void*,size_t,const void*,size_t);
int __real_LZ4_setStreamDecode(LZ4_streamDecode_t*,const char*,int);
int __real_LZ4_decompress_safe_continue(LZ4_streamDecode_t*,const char*,char*,int,int);
size_t __wrap_ZSTD_decompress_usingDict(ZSTD_DCtx* c,void* out,size_t cap,
                 const void* in,size_t n,const void* dict,size_t len) {
  if (observed) {
    need(cap<4096 && len<4096 && n<4096,"bounded Zstd fixture");
    observed->runs++;
    observed->frame.assign(static_cast<const char*>(in),n);
    if (len) {
      observed->loads++;
      observed->dict.assign(static_cast<const char*>(dict),len);
    }
  }
  size_t got=__real_ZSTD_decompress_usingDict(c,out,cap,in,n,dict,len);
  if (observed) {
    need(!ZSTD_isError(got) && got==cap,"valid Zstd frame");
    observed->logical.assign(static_cast<const char*>(out),got);
  }
  return got;
}
int __wrap_LZ4_setStreamDecode(LZ4_streamDecode_t* c,const char* dict,int len) {
  if (observed) {
    need(len>0 && len<4096,"LZ4 dictionary");
    observed->loads++;
    observed->dict.assign(dict,len);
  }
  return __real_LZ4_setStreamDecode(c,dict,len);
}
int __wrap_LZ4_decompress_safe_continue(LZ4_streamDecode_t* c,const char* in,char* out,int n,int cap) {
  if (observed) {
    need(cap>0 && cap<4096 && n>0 && n<4096,"bounded LZ4 fixture");
    observed->runs++;
    observed->frame.assign(in,n);
  }
  int got=__real_LZ4_decompress_safe_continue(c,in,out,n,cap);
  if (observed) {
    need(got==cap,"valid LZ4 frame");
    observed->logical.assign(out,got);
  }
  return got;
}
}

static string value(unsigned v) {
  string s;
  for (unsigned i=0; i<180+v*17; i++) s+=char(36+(13*i+5*v)%79);
  return s;
}

static string build(unsigned v, CompressionType tag,unsigned history,ChecksumType checksum) {
  Options opts;
  opts.db_host_id="synthetic-sst-host-000115";
  opts.compression=tag;
  opts.compression_opts.max_dict_bytes=history;
  BlockBasedTableOptions table;
  table.enable_index_compression=false;
  table.checksum=checksum;
  table.format_version=v;
  table.block_size=32768;
  opts.table_factory.reset(NewBlockBasedTableFactory(table));
  string name=filename(v,tag,history);
  SstFileWriter writer(EnvOptions(),opts);
  check(writer.Open(name));
  check(writer.Put("acct",value(v)));
  check(writer.Put("acct-z",value(v).substr(3)));
  check(writer.Finish());
  std::ifstream f(name,std::ios::binary);
  string s((std::istreambuf_iterator<char>(f)),{});
  need(s.size()>200 && s.size()<4096,"complete SST length");
  return s;
}

static BlockHandle meta(const string& bytes, const Footer& footer,const string& name) {
  BlockHandle h=footer.metaindex_handle();
  Block m{BlockContents(Slice(bytes.data()+h.offset(),h.size()))};
  std::unique_ptr<MetaBlockIter> it(m.NewMetaIterator());
  BlockHandle out;
  check(FindOptionalMetaBlock(it.get(),name,&out));
  return out;
}

static string contents(const string& bytes, const Footer& footer,const BlockHandle& h,unsigned tag) {
  need(h.offset()+h.size()+5<=bytes.size(),"bounds");
  check(VerifyBlockChecksum(footer.checksum_type(),bytes.data()+h.offset(),h.size(),"fixture",h.offset()));
  need(bytes.at(h.offset()+h.size())==tag,"type "+std::to_string(tag));
  return bytes.substr(h.offset(),h.size());
}

static string encoded(const string& payload,unsigned v,unsigned tag,size_t required) {
  Slice input(payload);
  if (tag<7 && v<=1) {
    need(input.size()>=8 && DecodeFixed32(input.data())==required,"legacy capacity");
    return payload.substr(8);
  } else {
    uint32_t n;
    need(GetVarint32(&input,&n) && n==required,"varint capacity");
    return input.ToString();
  }
}

static string result(unsigned tag,const string& frame,const string& history,const string& raw) {
  need(raw.size()<4096,"capacity");
  string out(raw.size(),0);
  if (tag<7) {
    int n=LZ4_decompress_safe_usingDict(frame.data(),out.data(),frame.size(),out.size(),history.data(),history.size());
    if (n<0) return "error";
    need(size_t(n)<=out.size(),"LZ4 count");
    out.resize(n);
  } else {
    need(ZSTD_getDictID_fromFrame(frame.data(),frame.size())==0,"raw history ID");
    auto d=ZSTD_createDCtx(); need(d,"codec context");
    size_t n=ZSTD_decompress_usingDict(d,out.data(),out.size(),frame.data(),frame.size(),history.data(),history.size());
    ZSTD_freeDCtx(d);
    if (ZSTD_isError(n)) return "error";
    need(n<=out.size(),"Zstd count");
    out.resize(n);
  }
  return out==raw?"equal":"different";
}

struct Case {
  unsigned v,tag;
  string data,raw,dict,frame;
  Footer footer;
  BlockHandle first,history,props;
  void row(std::ostream& file,const string& name,const string& bytes) const {
    file<<name<<" "<<v<<" "<<tag<<" "<<first.offset()<<" "<<first.size()<<" "
        <<show(bytes)<<" "<<show(raw)<<" "<<show(dict)<<'\n';
  }

  void read(bool cache) const {
    Options options;
    need(options.compression==kSnappyCompression,"default Snappy reader");
    BlockBasedTableOptions table;
    table.cache_index_and_filter_blocks=cache;
    options.table_factory.reset(NewBlockBasedTableFactory(table));
    auto stat=options.statistics=CreateDBStatistics();
    SstFileReader reader(options);
    check(reader.Open(filename(v,tag,dict.size())));
    auto prop=reader.GetTableProperties();
    need(prop && prop->num_entries==2 && prop->num_data_blocks==1 &&
         prop->data_size==first.size()+5 && prop->db_session_id==session &&
         prop->db_host_id=="synthetic-sst-host-000115" &&
         prop->compression_name==CompressionTypeToString(CompressionType(tag)),"properties");
    auto state=[&](){
      cout<<" "<<stat->getTickerCount(BLOCK_CACHE_COMPRESSION_DICT_MISS)
          <<":"<<stat->getTickerCount(BLOCK_CACHE_COMPRESSION_DICT_ADD)
          <<":"<<stat->getTickerCount(BLOCK_CACHE_COMPRESSION_DICT_HIT);
    };
    cout<<"read "<<v<<" "<<tag<<" "<<dict.size()<<" "<<cache;
    state();
    for (int i=0;i<2;i++) {
      ReadOptions ro; ro.fill_cache=false; ro.verify_checksums=true;
      Probe p;
      observed=&p;
      std::unique_ptr<Iterator> it(reader.NewIterator(ro));
      it->SeekToFirst();
      need(it->Valid() && it->key()=="acct" && it->value()==value(v),"first point");
      it->Next();
      need(it->Valid() && it->key()=="acct-z" && it->value()==value(v).substr(3),"second point");
      it->Next();
      need(!it->Valid(),"extra entry");
      check(it->status()); it.reset();
      observed=nullptr;
      need(p.runs==1 && p.loads==unsigned(!dict.empty()) && p.dict==dict &&
           p.frame==frame && p.logical==raw,"table to codec trace");
      state();
    }
    cout<<'\n';
    check(reader.VerifyChecksum());
  }
};

static void negatives(const Case&,std::ostream&);
static void metadata(const Case&,std::ostream&);
static void no_check(std::ostream&);
static void encoded_dictionary(const Case&);

int main() {
  std::cerr<<"codecs "<<LZ4_versionNumber()<<" "<<ZSTD_versionNumber()<<'\n';
  std::ofstream good("fixtures.txt"),bad("negative.txt"),more("special.txt");
  for(unsigned v=0;v<=5;v++) {
    const auto checktype=ChecksumType(v==0?1:std::min(v,4u));
    auto plain=build(v,kNoCompression,0,checktype);
    Footer f;
    check(f.DecodeFrom(plain,0));
    auto raw=contents(plain,f,BlockHandle(0,f.index_handle().offset()-5),0);
    for(unsigned tag:{4u,5u,7u,64u}) for(unsigned n:{0u,128u}) {
      Case c{v,tag,build(v,CompressionType(tag),n,checktype),raw};
      check(c.footer.DecodeFrom(c.data,0));
      need(c.footer.format_version()==v && c.footer.checksum_type()==checktype,"version and checksum");
      c.first=BlockHandle(0,c.footer.index_handle().offset()-5);
      auto data=contents(c.data,c.footer,c.first,tag);
      c.frame=encoded(data,v,tag,c.raw.size());
      auto index=contents(c.data,c.footer,c.footer.index_handle(),0);
      auto directory=contents(c.data,c.footer,c.footer.metaindex_handle(),0);
      c.props=meta(c.data,c.footer,kPropertiesBlockName);
      auto props=contents(c.data,c.footer,c.props,0);
      c.history=meta(c.data,c.footer,kCompressionDictBlockName);
      need(c.history.IsNull()==(n==0) && c.history.size()==n,"optional handle");
      if(n) c.dict=contents(c.data,c.footer,c.history,0);
      need(c.dict==raw.substr(0,n),"raw sample");
      need(result(tag,c.frame,c.dict,c.raw)=="equal","bounded decode");
      cout<<"file "<<v<<" "<<tag<<" "<<n<<" "<<c.data.size()<<" "<<c.first.size()
          <<" "<<c.history.offset()<<" "<<c.props.offset()<<" "<<c.footer.metaindex_handle().offset()
          <<" "<<result(tag,c.frame,"",c.raw)<<" "<<result(tag,c.frame,string(n,'!'),c.raw)<<'\n';
      c.read(false);
      c.read(true);
      c.row(good,"sst",c.data);
      if(n){ negatives(c,bad); metadata(c,more); }
      if(n && v==5 && tag==7) encoded_dictionary(c);
    }
  }
  need(synthetic_id==54 && good && bad,"synthetic file count");
  no_check(more);
  need(synthetic_id==56 && more,"extra checksum case");
}

static void reseal(string& bytes,const Case& c,const BlockHandle& h) {
  auto v=ComputeBuiltinChecksum(c.footer.checksum_type(),bytes.data()+h.offset(),h.size()+1);
  EncodeFixed32(bytes.data()+h.offset()+h.size()+1,v);
}

static void negatives(const Case& c,std::ostream& out) {
  // One complete file per tag, spanning the legacy and current encoding changes.
  if (!((c.v==0 && c.tag==4)||(c.v==1 && c.tag==5)||
        (c.v==2 && c.tag==7)||(c.v==5 && c.tag==64))) return;
  BlockHandle m=c.footer.metaindex_handle(),h=c.history;
  string encoded_handle;
  h.EncodeTo(&encoded_handle);
  size_t name=c.data.find(kCompressionDictBlockName,m.offset());
  size_t pos=name+kCompressionDictBlockName.size();
  need(name!=string::npos && pos+3<=m.offset()+m.size() && encoded_handle.size()==3 &&
       c.data.substr(pos,3)==encoded_handle && h.size()==128,"fixture meta record");
  auto trial=[&](const string& mode,const string& bytes,const BlockHandle& changed,bool checksum,bool open) {
    auto s=VerifyBlockChecksum(c.footer.checksum_type(),bytes.data()+changed.offset(),
                               changed.size(),"fixture",changed.offset());
    need(s.ok()==checksum && (s.ok()||s.IsCorruption()),"trailer control");
    cout<<"mutation "<<c.v<<" "<<c.tag<<" "<<mode<<" "<<unsigned(s.code());
    if(changed==m && checksum) {
      Block b{BlockContents(Slice(bytes.data()+m.offset(),m.size()))};
      std::unique_ptr<MetaBlockIter> it(b.NewMetaIterator());
      BlockHandle got;
      auto status=FindOptionalMetaBlock(it.get(),kCompressionDictBlockName,&got);
      if(mode=="meta-handle") need(status.IsCorruption(),"incomplete handle");
      else if(mode=="dict-range") need(status.ok() && got.size()==2048,"unfetched range");
      else need(status.ok() && got.IsNull(),"optional absent");
      cout<<" "<<unsigned(status.code())<<":"<<got.offset()<<":"<<got.size();
    } else cout<<" -";
    // No iterator on a damaged table. The one re-tagged but re-sealed
    // dictionary is checked as a raw block only.
    if(open) {
      {std::ofstream f("bad.sst",std::ios::binary);f.write(bytes.data(),bytes.size());need(bool(f),"write");}
      for(bool cache:{false,true}) {
        Options opts;
        BlockBasedTableOptions table;
        table.cache_index_and_filter_blocks=cache;
        opts.table_factory.reset(NewBlockBasedTableFactory(table));
        SstFileReader reader(opts);
        auto opened=reader.Open("bad.sst");
        cout<<" "<<unsigned(opened.code());
      }
    } else cout<<" - -";
    cout<<'\n';
    c.row(out,mode,bytes);
  };
  auto stale=[&](const string& mode,BlockHandle which,size_t location){
    string changed=c.data;
    changed.at(which.offset()+location)^=1;
    trial(mode,changed,which,false,true);
  };
  stale("meta-checksum",m,m.size()+1);
  stale("dict-checksum",h,h.size()+1);
  stale("dict-byte",h,31);
  stale("dict-type",h,h.size());
  stale("props-checksum",c.props,c.props.size()+1);
  stale("index-checksum",c.footer.index_handle(),c.footer.index_handle().size()+1);
  stale("data-checksum",c.first,c.first.size()+1);
  for(string kind:{"meta-handle","dict-range","meta-neighbor","meta-null"}) {
    string bytes=c.data;
    if(kind=="meta-handle") bytes.replace(pos,3,3,char(128));
    if(kind=="dict-range") bytes.replace(pos+1,2,string("\x80\x10",2));
    if(kind=="meta-neighbor") bytes.at(pos-1)='u';
    if(kind=="meta-null") bytes.replace(pos,3,3,0);
    reseal(bytes,c,m);
    trial(kind,bytes,m,true,true);
  }
  string other=c.data;
  other.at(h.offset()+h.size())=char(c.tag);
  reseal(other,c,h);
  trial("dict-tagged",other,h,true,false);
  string wrong=c.data;
  wrong.replace(h.offset(),h.size(),h.size(),'!');
  reseal(wrong,c,h);
  need(result(c.tag,c.frame,wrong.substr(h.offset(),h.size()),c.raw)=="different","different raw history");
  trial("dict-replaced",wrong,h,true,false);
}

static void metadata(const Case& c,std::ostream& out) {
  Options opts;
  BlockBasedTableOptions table;
  table.cache_index_and_filter_blocks=true;
  table.metadata_cache_options.unpartitioned_pinning=PinningTier::kAll;
  opts.table_factory.reset(NewBlockBasedTableFactory(table));
  auto stat=opts.statistics=CreateDBStatistics();
  SstFileReader reader(opts);
  check(reader.Open(filename(c.v,c.tag,c.dict.size())));
  for (int i=0;i<2;i++) {
    ReadOptions ro; ro.fill_cache=false; ro.verify_checksums=true;
    Probe p;
    observed=&p;
    std::unique_ptr<Iterator> it(reader.NewIterator(ro));
    it->SeekToFirst();
    need(it->Valid() && it->key()=="acct" && it->value()==value(c.v),"pinned point");
    check(it->status());
    it.reset(); observed=nullptr;
    need(p.runs==1 && p.loads==1 && p.dict==c.dict && p.logical==c.raw,"pinned dictionary");
  }
  ReadOptions no_io;
  no_io.read_tier=kBlockCacheTier; no_io.fill_cache=false;
  std::unique_ptr<Iterator> it(reader.NewIterator(no_io));
  it->SeekToFirst();
  need(!it->Valid() && it->status().IsIncomplete(),"cache-only miss");
  need(stat->getTickerCount(BLOCK_CACHE_COMPRESSION_DICT_MISS)==1 &&
       stat->getTickerCount(BLOCK_CACHE_COMPRESSION_DICT_ADD)==1 &&
       stat->getTickerCount(BLOCK_CACHE_COMPRESSION_DICT_HIT)==0,"retained data");
  cout<<"pin "<<c.v<<" "<<c.tag<<" 1:1:0 "<<unsigned(it->status().code())<<'\n';
  if(c.tag!=7)return;
  auto seq=reader.GetTableProperties()->external_sst_file_global_seqno_offset;
  need(seq>c.props.offset() && seq+8<=c.props.offset()+c.props.size() &&
       DecodeFixed64(c.data.data()+seq)==0,"global sequence position");
  string bytes=c.data;
  EncodeFixed64(bytes.data()+seq,42);
  auto status=VerifyBlockChecksum(c.footer.checksum_type(),bytes.data()+c.props.offset(),
                                  c.props.size(),"fixture",c.props.offset());
  need(status.IsCorruption(),"expected unadjusted checksum mismatch");
  {std::ofstream f("sequence.sst",std::ios::binary);f.write(bytes.data(),bytes.size());need(bool(f),"sequence");}
  SstFileReader r{Options()};
  check(r.Open("sequence.sst"));
  check(r.VerifyChecksum());
  cout<<"sequence "<<c.v<<" "<<c.tag<<" "<<seq<<" 42 "<<unsigned(status.code())<<" 0 0\n";
  c.row(out,"global-seqno",bytes);
}

static void no_check(std::ostream& out) {
  auto plain=build(5,kNoCompression,0,kNoChecksum);
  Footer f;
  check(f.DecodeFrom(plain,0));
  auto raw=contents(plain,f,BlockHandle(0,f.index_handle().offset()-5),0);
  Case c{5,7,build(5,kZSTD,128,kNoChecksum),raw};
  check(c.footer.DecodeFrom(c.data,0));
  need(c.footer.checksum_type()==kNoChecksum,"no-checksum selector");
  c.first=BlockHandle(0,c.footer.index_handle().offset()-5);
  c.frame=encoded(contents(c.data,c.footer,c.first,c.tag),c.v,c.tag,c.raw.size());
  c.history=meta(c.data,c.footer,kCompressionDictBlockName);
  c.dict=contents(c.data,c.footer,c.history,0);
  need(c.dict==raw.substr(0,128),"no-checksum dictionary");
  c.read(false);
  c.row(out,"no-checksum",c.data);
  string changed=c.data;
  changed.at(c.history.offset()+31)^=1;
  auto s=VerifyBlockChecksum(kNoChecksum,changed.data()+c.history.offset(),128,"fixture",c.history.offset());
  need(s.ok(),"no checksum on changed payload");
  changed.at(c.history.offset()+129)^=1;
  s=VerifyBlockChecksum(kNoChecksum,changed.data()+c.history.offset(),128,"fixture",c.history.offset());
  cout<<"none 5 7 0 "<<unsigned(s.code())<<'\n';
}

// Keep the original handle, tag and checksum all valid for this probe.
// The inner dictionary here is a complete self-contained Zstd stream.
static void encoded_dictionary(const Case& c) {
  string z(ZSTD_compressBound(c.dict.size()),0);
  size_t n=ZSTD_compress(z.data(),z.size(),c.dict.data(),c.dict.size(),3);
  need(!ZSTD_isError(n) && n+10<=c.dict.size(),"independent dictionary stream");
  z.resize(n);
  PutFixed32(&z,0x184d2a50);
  PutFixed32(&z,c.dict.size()-2-n-8);
  z.resize(c.dict.size()-2);
  need(result(kZSTD,z,"",c.dict)=="equal","prevalidated complete stream");
  string stored;
  PutVarint32(&stored,c.dict.size());
  stored+=z;
  need(stored.size()==c.history.size(),"same-size dictionary block");
  string bytes=c.data;
  bytes.replace(c.history.offset(),stored.size(),stored);
  bytes.at(c.history.offset()+stored.size())=char(kZSTD);
  reseal(bytes,c,c.history);
  need(contents(bytes,c.footer,c.history,kZSTD)==stored,"encoded dictionary checksum");
  {std::ofstream f("encoded.sst",std::ios::binary);f.write(bytes.data(),bytes.size());need(bool(f),"write");}
  for(bool cache:{false,true}) {
    Options opts;
    BlockBasedTableOptions table;
    table.cache_index_and_filter_blocks=cache;
    opts.table_factory.reset(NewBlockBasedTableFactory(table));
    SstFileReader reader(opts);
    Probe p; observed=&p;
    auto s=reader.Open("encoded.sst");
    observed=nullptr;
    check(s);
    need(p.runs==unsigned(cache) && !p.loads,"encoded dictionary dispatch");
    if(cache) need(p.frame==z && p.logical==c.dict,"cache decoding");
    cout<<"encoded "<<c.v<<" "<<c.tag<<" "<<cache<<" "<<unsigned(s.code())<<" "
        <<p.runs<<" "<<p.loads<<" "<<p.logical.size()<<'\n';
  }
  std::ofstream out("encoded.txt");
  c.row(out,"encoded",bytes);
  need(bool(out),"encoded fixture");
}
