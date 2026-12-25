// Native #115-format tables with both ZDICT selectors. Never invoke the node.
#include "common.h"
#include "zdict.h"
#include "zstd_errors.h"
#include <algorithm>
#include <cstdio>
#include <vector>

static unsigned train_calls, final_calls, cdict_calls, raw_calls, sample_calls, nested_final;
static bool in_train;
static unsigned last_error;
static size_t raw_length;
static string generated;
extern "C" {
size_t __real_ZSTD_compress_usingCDict(ZSTD_CCtx*,void*,size_t,const void*,size_t,const ZSTD_CDict*);
size_t __wrap_ZSTD_compress_usingCDict(ZSTD_CCtx* c,void* d,size_t cap,const void* s,size_t n,
                                      const ZSTD_CDict* dict) {
  if(in_train) ++sample_calls;
  else ++cdict_calls;
  need(!generated.empty() && ZSTD_getDictID_fromCDict(dict)==
       ZSTD_getDictID_fromDict(generated.data(),generated.size()),"writer CDict ID");
  return __real_ZSTD_compress_usingCDict(c,d,cap,s,n,dict);
}
size_t __real_ZSTD_compress_usingDict(ZSTD_CCtx*,void*,size_t,const void*,size_t,const void*,size_t,int);
size_t __wrap_ZSTD_compress_usingDict(ZSTD_CCtx* c,void* d,size_t cap,const void* s,size_t n,
                                     const void* dict,size_t len,int level) {
  ++raw_calls;
  raw_length=len;
  return __real_ZSTD_compress_usingDict(c,d,cap,s,n,dict,len,level);
}
size_t __real_ZDICT_trainFromBuffer(void*,size_t,const void*,const size_t*,unsigned);
size_t __wrap_ZDICT_trainFromBuffer(void* d,size_t n,const void* s,const size_t* lens,unsigned count) {
  ++train_calls;
  in_train=true;
  auto used=__real_ZDICT_trainFromBuffer(d,n,s,lens,count);
  in_train=false;
  last_error=unsigned(ZSTD_getErrorCode(used));
  if(!ZDICT_isError(used)) generated.assign(static_cast<const char*>(d),used);
  cout<<"train "<<n<<" "<<count<<" "<<generated.size()<<'\n';
  return used;
}
size_t __real_ZDICT_finalizeDictionary(void*,size_t,const void*,size_t,const void*,const size_t*,unsigned,ZDICT_params_t);
size_t __wrap_ZDICT_finalizeDictionary(void* d,size_t n,const void* raw,size_t rawSize,
                                     const void* s,const size_t* lens,unsigned count,ZDICT_params_t params) {
  if(in_train) ++nested_final;
  else ++final_calls;
  auto used=__real_ZDICT_finalizeDictionary(d,n,raw,rawSize,s,lens,count,params);
  last_error=unsigned(ZSTD_getErrorCode(used));
  if(!ZDICT_isError(used)) generated.assign(static_cast<const char*>(d),used);
  cout<<(in_train?"nested ":"finalize ")<<n<<" "<<count<<" "<<generated.size()<<" "<<params.compressionLevel<<" "<<params.dictID<<'\n';
  return used;
}
}

static string key(unsigned j) {
  return "acct-"+std::to_string(1000+j);
}
static string item(unsigned v,unsigned i) {
  return value(v)+"a"+std::to_string(i%3)+" sample "+std::to_string(i);
}

static string create(unsigned v, unsigned tag, bool trainer, ChecksumType checksum,
                     bool control=false, unsigned capacity=512) {
  Options opts;
  opts.db_host_id="synthetic-sst-host-000115";
  opts.compression=CompressionType(tag);
  auto& co=opts.compression_opts;
  need(!co.max_dict_bytes && !co.zstd_max_train_bytes && co.use_zstd_dict_trainer,
       "unexpected compression defaults");
  co.max_dict_bytes=capacity;
  co.zstd_max_train_bytes=16384;
  co.use_zstd_dict_trainer=trainer;
  BlockBasedTableOptions table;
  table.enable_index_compression=false;
  table.checksum=checksum;
  table.format_version=v;
  table.block_size=trainer && !control ? 160 : 32768;
  opts.table_factory.reset(NewBlockBasedTableFactory(table));
  string name=filename(v,tag,control ? 0 : 512);
  SstFileWriter writer(EnvOptions(),opts);
  generated.clear(); last_error=0; raw_length=0;
  train_calls=final_calls=cdict_calls=raw_calls=sample_calls=nested_final=0;
  check(writer.Open(name));
  if(trainer && !control) {
    for(unsigned i=0;i<32;i++) check(writer.Put(key(i),item(v,i)));
  } else {
    check(writer.Put("acct",value(v)));
    check(writer.Put("acct-z",value(v).substr(3)));
  }
  check(writer.Finish());
  if(control) {
    cout<<"fallback "<<tag<<" "<<trainer<<" "<<capacity<<" "<<train_calls<<" "<<final_calls
        <<" "<<last_error<<" "<<cdict_calls<<" "<<raw_calls<<" "<<raw_length<<'\n';
    need(train_calls==unsigned(trainer && capacity>0) && final_calls==unsigned(!trainer && capacity>0)
         && (last_error!=0)==(capacity!=0) && generated.empty() && !cdict_calls &&
         raw_calls==1 && !raw_length,"writer fallback");
  } else {
    if(std::getenv("RECHECK_FLAT_COUNT")) {
      cout<<"flat "<<cdict_calls+sample_calls<<" "<<raw_calls<<'\n';
      need(cdict_calls+sample_calls==(trainer?32u:1u) && raw_calls==0,"CDict writer");
    }
    cout<<"writer "<<cdict_calls<<" "<<raw_calls<<" "<<sample_calls<<" "<<nested_final<<'\n';
    need(cdict_calls==(trainer?32u:1u) && raw_calls==0,"CDict writer");
    need(train_calls==unsigned(trainer) && final_calls==unsigned(!trainer),"selector");
    need(!generated.empty() && generated.size()<=512,"generated dictionary");
  }
  std::ifstream f(name,std::ios::binary);
  string s((std::istreambuf_iterator<char>(f)),{});
  need(s.size()>200 && s.size()<32768,"complete SST length");
  return s;
}

static void load_multi(Case& c,bool cache) {
  Options options;
  need(options.compression==kSnappyCompression,"reader default");
  BlockBasedTableOptions table;
  table.cache_index_and_filter_blocks=cache;
  options.table_factory.reset(NewBlockBasedTableFactory(table));
  SstFileReader reader(options);
  check(reader.Open(filename(c.v,c.tag,c.dict.size())));
  auto prop=reader.GetTableProperties();
  need(prop && prop->num_entries==32 && prop->num_data_blocks==32 &&
       prop->db_session_id==session && prop->db_host_id=="synthetic-sst-host-000115" &&
       prop->compression_name==CompressionTypeToString(CompressionType(c.tag)),"multi properties");
  check(reader.VerifyChecksum());
  ReadOptions ro;
  ro.fill_cache=false;ro.verify_checksums=true;
  std::unique_ptr<Iterator> it(reader.NewIterator(ro));
  unsigned id=ZSTD_getDictID_fromDict(c.dict.data(),c.dict.size());
  size_t cursor=0;
  for(unsigned i=0;i<32;i++) {
    Probe p;
    observed=&p;
    if(!i)it->SeekToFirst();else it->Next();
    observed=nullptr;
    check(it->status());
    need(it->Valid() && it->key()==key(i) && it->value()==item(c.v,i),"multi point");
    need(p.runs==1 && p.loads==1 && p.dict==c.dict &&
         ZSTD_getDictID_fromFrame(p.frame.data(),p.frame.size())==id,"multi call");
    Slice s(c.data.data()+cursor,c.data.size()-cursor);
    uint32_t capacity;
    need(GetVarint32(&s,&capacity) && capacity==p.logical.size(),"capacity");
    size_t n=s.data()-(c.data.data()+cursor)+p.frame.size();
    BlockHandle h(cursor,n);
    string raw=contents(c.data,c.footer,h,c.tag);
    need(encoded(raw,c.v,c.tag,capacity)==p.frame,"frame");
    if(!i) {
      c.first=h;c.raw=p.logical;c.frame=p.frame;
      // Cross-check a plain single-row block directly, including restart offsets.
      string native;
      PutVarint32(&native,0);PutVarint32(&native,key(0).size()+8);
      PutVarint32(&native,item(c.v,0).size());
      native+=key(0);PutFixed64(&native,1);
      native+=item(c.v,0);PutFixed32(&native,0);PutFixed32(&native,1);
      need(native==c.raw,"logical block framing");
    }
    cursor+=n+5;
  }
  it->Next();check(it->status());
  need(!it->Valid() && cursor==prop->data_size,"multi end");
}

static void single(Case& c,ChecksumType type) {
  // A separate raw writer gives an independent expected block.
  string held=session;
  auto plain=build(c.v,kNoCompression,0,type);
  session=held;
  Footer f;
  check(f.DecodeFrom(plain,0));
  c.raw=contents(plain,f,BlockHandle(0,f.index_handle().offset()-5),0);
  c.first=BlockHandle(0,c.footer.index_handle().offset()-5);
  c.frame=encoded(contents(c.data,c.footer,c.first,c.tag),c.v,c.tag,c.raw.size());
  c.read(false);
  c.read(true);
}

static int direct(const Case& c,const string& dict) {
  auto d=ZSTD_createDCtx();need(d,"DCtx");
  string out(c.raw.size(),0);
  auto n=ZSTD_decompress_usingDict(d,out.data(),out.size(),c.frame.data(),c.frame.size(),dict.data(),dict.size());
  ZSTD_freeDCtx(d);
  if(ZSTD_isError(n))return ZSTD_getErrorCode(n);
  need(n==out.size() && out==c.raw,"direct result");
  return 0;
}

// Reseal the dictionary trailer, preserving all other blocks and handles.
// Test only the bounded native codec on the changed dictionary.
static void mutations(const Case& c,unsigned trainer,size_t h,std::ostream& bad) {
  if (!((c.v==0 && c.tag==7) || (c.v==5 && c.tag==64))) return;
  for(const string& mode:std::vector<string>{"magic","id","huf","rep"}) {
    auto copy=c.data;
    auto p=copy.data()+c.history.offset();
    if(mode=="magic") p[0]^=1;
    if(mode=="id") p[4]^=1;
    if(mode=="huf") p[8]=0;
    if(mode=="rep") EncodeFixed32(p+h-12,0);
    auto checksum=ComputeBuiltinChecksum(c.footer.checksum_type(),p,c.dict.size()+1);
    EncodeFixed32(p+c.dict.size()+1,checksum);
    auto changed=contents(copy,c.footer,c.history,0);
    need(changed!=c.dict,"changed dictionary");
    int err=direct(c,changed);
    need(err==((mode=="magic" || mode=="id")?32:30),"codec rejection");
    string name=(trainer?"train-":"finalize-")+mode;
    cout<<"mutation "<<name<<" "<<c.v<<" "<<c.tag<<" "<<err<<'\n';
    c.row(bad,name,copy);
  }
}

int main() {
  need(ZSTD_versionNumber()==10506,"runtime codec");
  if(std::getenv("RECHECK_FALLBACK")) {
    for(unsigned tag:{7u,64u}) for(unsigned n:{0u,64u,512u}) {
      Case c{5,tag,create(5,tag,n!=64,ChecksumType(4),true,n)};
      check(c.footer.DecodeFrom(c.data,0));
      c.history=meta(c.data,c.footer,kCompressionDictBlockName);
      need(c.history.IsNull(),"absent dictionary");
      single(c,ChecksumType(4));
      need(!ZSTD_getDictID_fromFrame(c.frame.data(),c.frame.size()) && direct(c,"")==0,
           "zero ID fallback");
      cout<<"absent "<<tag<<" "<<n<<" "<<c.first.size()<<" "<<c.raw.size()<<'\n';
    }
    return 0;
  }
  ColumnFamilyOptions cf;
  const auto& co=cf.compression_opts;
  auto offset=[](const auto& base,const auto& field){
    return reinterpret_cast<uintptr_t>(&field)-reinterpret_cast<uintptr_t>(&base);
  };
  cout<<"layout "<<offset(cf,cf.compression)<<" "<<offset(cf,cf.bottommost_compression)
      <<" "<<offset(cf,cf.bottommost_compression_opts)<<" "<<offset(cf,co)<<" "<<sizeof(co)
      <<" "<<offset(co,co.level)<<" "<<offset(co,co.max_dict_bytes)
      <<" "<<offset(co,co.zstd_max_train_bytes)<<" "<<offset(co,co.parallel_threads)
      <<" "<<offset(co,co.use_zstd_dict_trainer)<<'\n';
  cout<<"defaults "<<unsigned(cf.compression)<<" "<<unsigned(cf.bottommost_compression)
      <<" "<<co.level<<" "<<co.max_dict_bytes<<" "<<co.zstd_max_train_bytes
      <<" "<<co.parallel_threads<<" "<<co.use_zstd_dict_trainer<<'\n';
  std::ofstream finalized("fixtures.txt"),trained("trained.txt"),bad("negative.txt");
  for(bool trainer:{false,true})for(unsigned v=0;v<=5;v++)for(unsigned tag:{7u,64u}) {
    ChecksumType type=ChecksumType(v==0?1:std::min(v,4u));
    Case c{v,tag,create(v,tag,trainer,type)};
    check(c.footer.DecodeFrom(c.data,0));
    need(c.footer.format_version()==v && c.footer.checksum_type()==type,"version checksum");
    c.history=meta(c.data,c.footer,kCompressionDictBlockName);
    c.dict=contents(c.data,c.footer,c.history,0);
    need(c.dict==generated && DecodeFixed32(c.dict.data())==0xec30a437,"dictionary bytes");
    unsigned id=ZSTD_getDictID_fromDict(c.dict.data(),c.dict.size());
    auto h=ZDICT_getDictHeaderSize(c.dict.data(),c.dict.size());
    need(id && !ZDICT_isError(h) && h<c.dict.size(),"dictionary header");
    if(c.dict.size()!=512)
      need(!std::rename(filename(v,tag,512).c_str(),filename(v,tag,c.dict.size()).c_str()),"file name");
    if(trainer) {load_multi(c,false);load_multi(c,true);}
    else single(c,type);
    need(id==ZSTD_getDictID_fromFrame(c.frame.data(),c.frame.size()),"frame ID");
    auto wrong=c.dict;wrong[4]^=1;
    need(direct(c,c.dict)==0 && direct(c,"")==32 && direct(c,wrong)==32,"codec ID control");
    cout<<"file "<<trainer<<" "<<v<<" "<<tag<<" "<<c.data.size()<<" "<<c.first.size()
        <<" "<<c.history.offset()<<" "<<c.history.size()<<" "<<h<<" "<<id<<" "<<c.raw.size()
        <<" "<<c.footer.index_handle().offset()<<" "<<c.footer.metaindex_handle().offset()
        <<" "<<unsigned(type)<<'\n';
    mutations(c,trainer,h,bad);
    c.row(trainer?trained:finalized,"sst",c.data);
  }
  need(bad && trained && finalized && synthetic_id==36,"file count");
}
