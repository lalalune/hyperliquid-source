// MIT. Public, separately built C/C++ libraries and deterministic synthetic data only.
static unsigned sample_bytes;
#include "fixture.inc"
#include <cstring>
#include <vector>
#include "options/cf_options.h"
#include "rocksdb/memory_allocator.h"
#include "zstd_errors.h"
#include "zdict.h"

static_assert(kZSTD==7 && kZSTDNotFinalCompression==64 && kLatestFormatVersion==5);
static_assert(Status::kCorruption==2 && Status::kNotSupported==3);
#ifdef ROCKSDB_ZSTD_DDICT
#error Expected the raw dictionary path
#endif
using std::string;
constexpr size_t limit=1024*1024;
static const CompressionType tags[]={kZSTD,kZSTDNotFinalCompression};

struct CodecTrace {
  size_t calls=0, digested=0, capacity=0, used=0;
  string input, dict;
};
static thread_local CodecTrace* active=nullptr;
extern "C" {
size_t __real_ZSTD_decompress_usingDict(ZSTD_DCtx*,void*,size_t,const void*,size_t,const void*,size_t);
size_t __real_ZSTD_decompress_usingDDict(ZSTD_DCtx*,void*,size_t,const void*,size_t,const ZSTD_DDict*);
size_t __wrap_ZSTD_decompress_usingDict(ZSTD_DCtx* c,void* o,size_t n,const void* s,size_t z,const void* d,size_t m) {
  if (active) {
    need(c && n<=limit && z<=limit && m<=limit,"unexpected contract");
    active->calls++;
    active->capacity=n;
    active->input.assign(static_cast<const char*>(s),z);
    if (m) active->dict.assign(static_cast<const char*>(d),m);
  }
  size_t result=__real_ZSTD_decompress_usingDict(c,o,n,s,z,d,m);
  if (active) active->used=result;
  return result;
}
size_t __wrap_ZSTD_decompress_usingDDict(ZSTD_DCtx* c,void* o,size_t n,const void* s,size_t z,const ZSTD_DDict* d) {
  if (active) active->digested++;
  return __real_ZSTD_decompress_usingDDict(c,o,n,s,z,d);
}
}

struct Alloc final:MemoryAllocator {
  std::vector<size_t> requests;
  const char* Name()const override{return "fixture";}
  void* Allocate(size_t n)override{
    need(n<=limit,"fixture allocation guard");
    requests.push_back(n);
    return new char[n];
  }
  void Deallocate(void* p)override{delete[] static_cast<char*>(p);}
};

static string shown(const string& v){return v.empty()?"-":hex(v);}
static string prefix(uint32_t n) {string s; PutVarint32(&s,n); return s;}
static string sample(unsigned v) {
  string value(144+v*37,'Q');
  if (v%2) for(size_t i=0;i<value.size();i++) value[i]="abcdEF"[i%6];
  return value;
}
static string compress(const string& input,bool known=true,bool checksum=false,const string& dict="") {
  ZSTD_CCtx* c=ZSTD_createCCtx();
  need(c,"create compressor");
  auto set=[&](ZSTD_cParameter k,int val){need(!ZSTD_isError(ZSTD_CCtx_setParameter(c,k,val)),"set parameter");};
  set(ZSTD_c_compressionLevel,3);
  set(ZSTD_c_contentSizeFlag,known);
  set(ZSTD_c_checksumFlag,checksum);
  if (!dict.empty()) need(!ZSTD_isError(ZSTD_CCtx_loadDictionary(c,dict.data(),dict.size())),"load compressor dictionary");
  string z(ZSTD_compressBound(input.size()),0);
  size_t n=ZSTD_compress2(c,z.data(),z.size(),input.data(),input.size());
  need(!ZSTD_isError(n),"compress");
  z.resize(n);
  ZSTD_freeCCtx(c);
  return z;
}

struct Decode {string kind,output; size_t code;};
static Decode codec(const string& input,uint32_t cap,const string& dict) {
  need(cap<=limit,"codec guard");
  string out(cap,0);
  auto c=ZSTD_createDCtx();
  need(c,"create decompressor");
  size_t n=ZSTD_decompress_usingDict(c,out.data(),out.size(),input.data(),input.size(),dict.data(),dict.size());
  ZSTD_freeDCtx(c);
  if (ZSTD_isError(n)) return {"codec-error","",size_t(ZSTD_getErrorCode(n))};
  need(n<=cap,"bounded output");
  out.resize(n);
  return {"ok",out,0};
}

// Only call the high-level API on valid frames or prefix rejections.
// Classify decoder errors at the documented codec boundary.
static void check_block(const string& input,CompressionType tag,unsigned v,const string& dict,
                        bool parsed,uint32_t cap,const string& body,const string& expected) {
  UncompressionContext context(tag);
  UncompressionDict dictionary(dict,true);
  UncompressionInfo info(context,dictionary,tag);
  ImmutableOptions options{Options()};
  Alloc allocator;
  BlockContents block(Slice("unchanged"));
  string frame=input+char(tag)+string(4,0);
  CodecTrace t;
  active=&t;
  Status s=UncompressSerializedBlock(info,frame.data(),input.size(),&block,v,options,&allocator);
  active=nullptr;
  need(t.digested==0 && t.calls==size_t(parsed),"decoder call count");
  if (!parsed) {
    need(s.IsCorruption() && s.ToString()==
         "Corruption: Corrupted compressed block contents: "+CompressionTypeToString(tag),s.ToString().c_str());
    need(allocator.requests.empty() && block.data==Slice("unchanged"),"prefix refusal");
    return;
  }
  check(s);
  need(allocator.requests==std::vector<size_t>{cap},"allocation length");
  need(t.input==body && t.capacity==cap && t.dict==dict,"raw codec arguments");
  need(!ZSTD_isError(t.used) && t.used==expected.size() && block.own_bytes() &&
       block.data.size()==t.used && block.data.ToString()==expected,"actual logical length");
}

static void probe(const string& name,const string& input,const string& status,
                  const string& expected="",const string& dict="") {
  size_t n=input.size();
  const char* p=input.data();
  uint32_t cap=0;
  bool parsed=compression::GetDecompressedSizeInfo(&p,&n,&cap);
  Decode d={"prefix-error","",0};
  string body;
  if (parsed) {
    body.assign(p,n);
    d=cap<=limit ? codec(body,cap,dict) : Decode{"limit","",0};
  }
  need(d.kind==status && d.output==expected,name.c_str());
  unsigned count=0;
  if (d.kind=="ok" || !parsed) {
    for(auto tag:tags) for(unsigned v=0;v<6;v++) {
      check_block(input,tag,v,dict,parsed,cap,body,expected);
      ++count;
    }
  }
  std::cout<<"case "<<name<<" "<<shown(input)<<" "<<shown(dict)<<" "
           <<(parsed?std::to_string(cap):"-")<<" "<<d.kind<<" "<<d.code<<" "
           <<shown(d.output)<<" "<<count<<'\n';
}

static void points(const fs::path& dir,unsigned v,CompressionType tag,bool with_dict,bool log) {
  Options options;
  need(options.compression==kSnappyCompression,"default reader");
  DB* db=nullptr;
  check(DB::OpenForReadOnly(options,dir.string(),&db));
  ReadOptions read;
  read.fill_cache=false;
  read.verify_checksums=true;
  auto value=sample(v);
  for(unsigned index=0;index<2;index++) {
    CodecTrace t;
    string got;
    active=&t;
    auto s=db->Get(read,index?"acct-z":"acct",&got);
    active=nullptr;
    check(s);
    need(got==(index?value.substr(3):value),"fresh point content");
    need(t.calls==1 && !t.digested && !ZSTD_isError(t.used) && t.used==t.capacity,"traced SST call");
    need(t.dict.size()==(with_dict?128:0),"sampled dictionary length");
    if (log) std::cout<<"point "<<v<<" "<<unsigned(tag)<<" "<<with_dict<<" "<<index<<" "
                      <<t.capacity<<" "<<t.dict.size()<<" "<<t.input.size()<<'\n';
  }
  check(db->Close());
  delete db;
}

static void tables(const fs::path& root,bool cross) {
  if (!cross) need(fs::create_directory(root),"fresh synthetic directory");
  for(unsigned v=0;v<6;v++) {
    auto dir=root/std::to_string(v);
    string raw;
    if (!cross) {
      need(fs::create_directory(dir),"fresh version");
      sample_bytes=0;
      auto plain=save(dir/"plain",v,kNoCompression,sample(v));
      raw=plain.frame.substr(0,plain.frame.size()-5);
    }
    for(auto tag:tags) for(bool with_dict:{false,true}) {
      string label=std::to_string(tag)+(with_dict?"-dict":"");
      auto path=dir/label;
      if (!cross) {
        sample_bytes=with_dict?128:0;
        auto block=save(path,v,tag,sample(v));
        string input=block.frame.substr(0,block.frame.size()-5);
        string dict=raw.substr(0,sample_bytes);
        string body=input.substr(prefix(raw.size()).size());
        need(input==prefix(raw.size())+body,"all-version prefix");
        const ChecksumType checksum=v?kXXH3:kCRC32c;
        auto verify=[&](CompressionType test){
          return ComputeBuiltinChecksumWithLastByte(checksum,input.data(),input.size(),char(test))
                 ==DecodeFixed32(block.frame.data()+input.size()+1);
        };
        need(verify(tag) && !verify(tag==kZSTD?kZSTDNotFinalCompression:kZSTD) &&
             !verify(kSnappyCompression),"trailer tag is checksummed");
        need(codec(body,raw.size(),dict).output==raw,"native plain comparison");
        for(auto alias:tags) check_block(input,alias,v,dict,true,raw.size(),body,raw);
        if (with_dict) {
          auto missing=codec(body,raw.size(),"");
          std::cout<<"dictionary "<<v<<" "<<unsigned(tag)<<" "<<hex(block.frame)<<" "
                   <<hex(block.footer)<<" "<<hex(dict)<<" "<<missing.kind<<" "<<missing.code<<" "
                   <<(missing.output==raw)<<'\n';
        } else {
          std::cout<<"sst "<<v<<" "<<unsigned(tag)<<" "<<hex(block.frame)<<" "
                   <<hex(block.footer)<<" "<<hex(raw)<<'\n';
        }
      }
      points(path,v,tag,with_dict,true);
    }
  }
}

// Seven historical, single-raw-block codec frames from the published
// legacy headers. The RocksDB trailer byte and the inner format are separate.
static string legacy(unsigned v) {
  string header;
  PutFixed32(&header,v==1?0x1eb52ffdu:0xfd2fb520u+v);
  if (v>=4) header.push_back(0);
  if (v==7) header.push_back(0);
  return header+string("\x40\x00\x03" "abc" "\xc0\x00\x00",9);
}

static void legacy_cases() {
  string a=compress("ABC");
  for(unsigned v=1;v<=7;v++) {
    auto raw=legacy(v);
    probe("legacy-"+std::to_string(v),prefix(3)+raw,"ok","abc");
    probe("legacy-mixed-"+std::to_string(v),prefix(9)+a+raw+a,"ok","ABCabcABC");
  }
  // 1.5.6 and 1.6.0 may produce different trained dictionary bytes.
  // Keep the complete reports individually for both versions.
  string all;
  std::vector<size_t> lengths;
  for(unsigned i=0;i<512;i++) {
    string row="checkpoint/partition/"+std::to_string(i%19)+"/entry/"+std::to_string(i);
    for(unsigned j=0;j<96;j++) row.push_back(char((j*17+(i%11)*73)%253));
    all+=row;
    lengths.push_back(row.size());
  }
  string dict(1024,0);
  size_t n=ZDICT_trainFromBuffer(dict.data(),dict.size(),all.data(),lengths.data(),lengths.size());
  need(!ZDICT_isError(n),"train fixture");
  dict.resize(n);
  auto text=all.substr(97,218);
  auto frame=compress(text,true,true,dict);
  unsigned id=ZSTD_getDictID_fromDict(dict.data(),dict.size());
  need(id && ZSTD_getDictID_fromFrame(frame.data(),frame.size())==id,"dictionary identity");
  probe("trained",prefix(text.size())+frame,"ok",text,dict);
  probe("trained-absent",prefix(text.size())+frame,"codec-error");
  auto different=dict;
  different[4]^=1;
  probe("trained-id-changed",prefix(text.size())+frame,"codec-error","",different);
}

static void cases() {
  string x="abc",y="XYZXYZ";
  auto a=compress(x),b=compress(y,false),empty=compress("");
  need(ZSTD_getFrameContentSize(a.data(),a.size())==x.size(),"present frame content size");
  need(ZSTD_getFrameContentSize(b.data(),b.size())==ZSTD_CONTENTSIZE_UNKNOWN,"omitted frame content size");
  probe("one",prefix(3)+a,"ok",x);
  const string repeated("\x28\xb5\x2f\xfd\x20\x03\x1b\0\0R",10);
  probe("rle",prefix(3)+repeated,"ok","RRR");
  probe("at-guard",prefix(limit)+a,"ok",x);
  probe("zero",prefix(0)+empty,"ok");
  probe("zero-body",prefix(0),"ok");
  probe("no-size",prefix(6)+b,"ok",y);
  // Exercise the single-shot decoder's header bound with the same six
  // logical bytes and a six-byte destination, independent of the window.
  auto window=b;
  need(window.size()>6 && window[4]==0,"separate window descriptor");
  window[5]=char(0xaf);
  probe("window-log31",prefix(6)+window,"ok",y);
  window[5]=char(0xb0);
  probe("window-log32",prefix(6)+window,"codec-error");
  auto wrong_size=a;
  need(wrong_size.size()>6 && wrong_size[4]==0x20,"single segment descriptor");
  wrong_size[5]=4;
  probe("changed-frame-size",prefix(9)+wrong_size,"codec-error");
  probe("more-space",prefix(9)+a,"ok",x);
  probe("less-space",prefix(2)+a,"codec-error");
  probe("no-space",prefix(0)+a,"codec-error");
  probe("empty-input","","prefix-error");
  probe("prefix-truncated",string(1,char(128)),"prefix-error");
  probe("prefix-six",string(5,char(128))+prefix(3)+a,"prefix-error");
  probe("overlong",string("\x83\x00",2)+a,"ok",x);
  probe("fifth-high",string("\x83\x80\x80\x80\x10",5)+a,"ok",x);
  probe("max-u32",prefix(UINT32_MAX)+a,"limit");
  probe("over-guard",prefix(limit+1)+a,"limit");
  probe("multi",prefix(9)+a+b,"ok",x+y);
  probe("multi-small",prefix(8)+a+b,"codec-error");
  probe("multi-empty",prefix(3)+empty+a+empty,"ok",x);
  string skip("\x50\x2a\x4d\x18\x03\0\0\0abc",11);
  probe("skippable",prefix(9)+skip+a+skip+b+skip,"ok",x+y);
  probe("skip-only",prefix(0)+skip,"ok");
  probe("skip-short",prefix(0)+skip.substr(0,10),"codec-error");
  probe("trailing",prefix(3)+a+"!","codec-error");
  probe("trailing-long",prefix(3)+a+"abcdef","codec-error");
  probe("body-truncated",prefix(3)+a.substr(0,a.size()-1),"codec-error");
  auto checked=compress(x,true,true);
  probe("inner-checksum",prefix(3)+checked,"ok",x);
  checked.back()^=1;
  probe("inner-checksum-changed",prefix(3)+checked,"codec-error");
  probe("foreign-raw",prefix(3)+"abc","codec-error");
  char bytes[3];
  const string snappy_body=prefix(3)+string("\x08")+"abc";
  need(snappy::RawUncompress(snappy_body.data(),snappy_body.size(),bytes) && string(bytes,3)=="abc","baseline Snappy");
  need(LZ4_decompress_safe("\x30" "abc",bytes,4,3)==3 && string(bytes,3)=="abc","baseline LZ4");
  probe("foreign-snappy",snappy_body,"codec-error");
  probe("foreign-lz4",prefix(3)+string("\x30")+"abc","codec-error");
  probe("magic-changed",prefix(3)+"!"+a.substr(1),"codec-error");
  string dict;
  for(unsigned i=0;i<256;i++)dict+=char((i*173+37)&255);
  string text=dict.substr(43,111)+dict.substr(25,71);
  string ref=compress(text,false,true,dict);
  need(ZSTD_getDictID_fromFrame(ref.data(),ref.size())==0,"raw dictionary ID");
  probe("raw-dict",prefix(text.size())+ref,"ok",text,dict);
  probe("raw-dict-absent",prefix(text.size())+ref,"codec-error");
  probe("raw-dict-changed",prefix(text.size())+ref,"codec-error","",string(dict.size(),'!'));
  probe("raw-dict-optional",prefix(3)+a,"ok",x,dict);
}

static void size_matrix() {
  // Size-prefix, size-header and block boundaries. Never allocate a claimed
  // length from a malformed input.
  const unsigned sizes[]={0,1,2,3,7,8,16,31,63,127,128,255,256,257,16383,16384,65535,
                          65791,65792,131071,131072,131073,262145,1048576};
  for(unsigned n:sizes) {
    string data(n,0);
    for(unsigned j=0;j<n;j++) data[j]=char((j*19u+j/163u)%251);
    size_t bodies=0,reads=0;
    for(bool known:{false,true}) for(bool check_sum:{false,true}) {
      string frame=compress(data,known,check_sum);
      auto size=ZSTD_getFrameContentSize(frame.data(),frame.size());
      need(size==(known?n:ZSTD_CONTENTSIZE_UNKNOWN),"frame size field");
      need(codec(frame,n,"").output==data,"exact size boundary");
      if(n) need(codec(frame,n-1,"").kind=="codec-error","insufficient space");
      for(auto tag:tags) for(unsigned v=0;v<6;v++) {
        check_block(prefix(n)+frame,tag,v,"",true,n,frame,data);
        ++reads;
      }
      ++bodies;
    }
    std::cout<<"sizes "<<n<<' '<<bodies<<' '<<reads<<'\n';
  }
}

int main(int argc,char** argv) {
  need(argc==2 || (argc==3 && string(argv[2])=="cross"),"fresh output or cross-reference directory");
  std::cerr<<"runtime "<<ZSTD_versionNumber()<<" header "<<ZSTD_VERSION_NUMBER<<'\n';
  need(ZSTD_versionNumber()==ZSTD_VERSION_NUMBER,"codec header");
  need(ZSTD_Supported() && ZSTDNotFinal_Supported(),"both decoder tags");
  tables(argv[1],argc==3);
  if (argc==2) { cases(); legacy_cases(); size_matrix(); }
}
