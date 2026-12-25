// MIT. Offline fixtures. Include only blocks41's table producer, before its LZ4 decoder.
static bool allow_index;
#include "fixture.inc"
#include <cstring>
#include <vector>
#include "options/cf_options.h"
#include "rocksdb/memory_allocator.h"

static_assert(sizeof(z_stream) == 112);
static_assert(offsetof(z_stream, zalloc) == 64 && offsetof(z_stream, zfree) == 72);
static_assert(kZlibCompression == 2 && Z_STREAM_ERROR == -2);
static_assert(Status::kCorruption == 2 && Status::kNotSupported == 3);
static bool solo;
static unsigned initialized, inflated, ended, dictionaries;
static bool observe;

#ifdef TRACE
// Observe the real entry points without changing either arguments or results.
extern "C" {
int __real_inflateInit2_(z_streamp, int, const char*, int);
int __real_inflate(z_streamp, int);
int __real_inflateEnd(z_streamp);
int __real_inflateSetDictionary(z_streamp, const Bytef*, uInt);
int __wrap_inflateInit2_(z_streamp s, int bits, const char* version, int size) {
  if (observe) {
    unsigned char zero[sizeof *s] = {};
    need(s && std::memcmp(zero, s, sizeof *s) == 0, "nonzero RocksDB z_stream");
    need(bits == -14 && std::string(version) == "1.3.1" && size == 112, "inflate ABI");
    ++initialized;
  }
  int status = __real_inflateInit2_(s, bits, version, size);
  if (observe) need(status == (solo ? Z_STREAM_ERROR : Z_OK), "initializer status");
  return status;
}
int __wrap_inflate(z_streamp s, int flush) {
  if (observe) {
    need(flush == Z_SYNC_FLUSH, "flush option");
    ++inflated;
  }
  return __real_inflate(s, flush);
}
int __wrap_inflateEnd(z_streamp s) {
  if (observe) ++ended;
  return __real_inflateEnd(s);
}
int __wrap_inflateSetDictionary(z_streamp s, const Bytef* p, uInt n) {
  if (observe) ++dictionaries;
  return __real_inflateSetDictionary(s, p, n);
}
}
#endif

static void begin() {
  initialized = inflated = ended = dictionaries = 0;
  observe = true;
}
static void finish(bool parsed, bool dict = false) {
  observe = false;
#ifdef TRACE
  need(initialized == unsigned(parsed), "initializer calls");
  need((inflated > 0) == (parsed && !solo), "inflate reachability");
  need(ended == unsigned(parsed && !solo), "inflateEnd reachability");
  need(dictionaries == unsigned(dict && parsed && !solo), "dictionary reachability");
  std::cout << " init=" << initialized << " inflate=" << inflated
            << " dict=" << dictionaries << " end=" << ended;
#endif
  std::cout << '\n';
}

static void* allocate(void*, uInt n, uInt size) { return std::calloc(n, size); }
static void release(void*, void* p) { std::free(p); }

static void callback_test() {
  for (unsigned mask = 0; mask != 4; ++mask) {
    z_stream s = {};
    if (mask & 1) s.zalloc = allocate;
    if (mask & 2) s.zfree = release;
    int rc = inflateInit2(&s, -14);
    need(rc == (solo && mask != 3 ? Z_STREAM_ERROR : Z_OK), "callback mask");
    std::cout << "callbacks " << mask << " result=" << rc;
    if (rc == Z_OK) {
      unsigned char raw[] = {0x73,0x74,0x72,0x06,0x00};
      unsigned char dst[10] = {};
      s.next_in = raw;
      s.avail_in = sizeof raw;
      s.next_out = dst;
      s.avail_out = sizeof dst;
      need(inflate(&s, Z_SYNC_FLUSH) == Z_STREAM_END && s.total_out == 3 &&
           std::memcmp(dst,"ABC",3)==0, "positive callback decode");
      need(inflateEnd(&s) == Z_OK, "callback cleanup");
      std::cout << " decoded=ABC";
    }
    std::cout << '\n';
  }
}

class CountingAllocator final : public MemoryAllocator {
 public:
  std::vector<size_t> requests;
  const char* Name() const override { return "offline"; }
  void* Allocate(size_t n) override {
    requests.push_back(n);
    return new char[n];
  }
  void Deallocate(void* p) override { delete[] static_cast<char*>(p); }
};

static void corrupt(const Status& status) {
  need(status.IsCorruption() &&
       status.ToString()=="Corruption: Corrupted compressed block contents: Zlib",
       status.ToString().c_str());
}

static void decode(const char* name, unsigned version, std::string input,
                   bool parsed, const std::string* plain, bool dict=false) {
  UncompressionContext context(kZlibCompression);
  UncompressionDict dictionary(dict ? "abc" : "", false);
  UncompressionInfo info(context, dictionary, kZlibCompression);
  ImmutableOptions config{Options()};
  CountingAllocator allocator;
  BlockContents block(Slice("sentinel"));
  const size_t len = input.size();
  input.append("\x02\0\0\0\0",5);
  begin();
  Status s=UncompressSerializedBlock(info, input.data(), len, &block, version, config, &allocator);
  std::cout << "direct " << name << " v=" << version << " status=" << int(s.code())
            << " payload=" << len << " output=";
  if (solo || !plain) {
    corrupt(s);
    need(!block.own_bytes() && block.data == Slice("sentinel"), "unexpected publication");
    need(!(solo || !parsed) || allocator.requests.empty(), "early block allocation");
    std::cout << '-';
  } else {
    check(s);
    need(block.own_bytes() && block.data.ToString() == *plain, "wrong payload");
    std::cout << block.data.size();
  }
  std::cout << " allocations=";
  if (allocator.requests.empty()) std::cout << '-';
  for (size_t n : allocator.requests) std::cout << n << ',';
  finish(parsed, dict);
}

static std::string value(unsigned v) {
  std::string x(144 + v*37,'Q');
  if (v%2) for (size_t i=0;i<x.size();++i) x[i]="abcdEF"[i%6];
  return x;
}

static void generate(const fs::path& dir) {
  need(!solo && fs::create_directory(dir), "new fixtures only");
  // First reproduce the default-index observation separately.
  allow_index=true;
  save(dir/"with-index",0,kZlibCompression,value(0));
  allow_index=false;
  for (unsigned v=0;v<=5;++v) {
    auto prefix=dir/std::to_string(v);
    need(fs::create_directory(prefix),"new version");
    auto p=save(prefix/"plain",v,kNoCompression,value(v));
    auto z=save(prefix/"zlib",v,kZlibCompression,value(v));
    auto raw=p.frame.substr(0,p.frame.size()-5);
    std::cout << "sst " << v << " 2 " << hex(z.frame) << ' ' << hex(z.footer)
              << ' ' << hex(raw) << '\n';
  }
}

static fs::path sst(const fs::path& dir) {
  fs::path answer;
  for (auto& f : fs::directory_iterator(dir)) {
    if (f.path().extension()==".sst") {
      need(answer.empty(),"multiple SSTs");
      answer=f.path();
    }
  }
  need(!answer.empty(),"missing SST");
  return answer;
}

static Footer read_footer(const fs::path& path) {
  std::ifstream f(path, std::ios::binary);
  std::string data(Footer::kMaxEncodedLength,0);
  f.seekg(-static_cast<std::streamoff>(data.size()),std::ios::end);
  uint64_t offset=f.tellg();
  f.read(data.data(),data.size());
  need(f.good(),"short footer");
  Footer footer;
  check(footer.DecodeFrom(Slice(data),offset));
  return footer;
}

static int index_tag(const fs::path& path) {
  auto index=read_footer(path).index_handle();
  std::ifstream f(path, std::ios::binary);
  f.seekg(index.offset()+index.size());
  return f.get();
}

static void test_index(const fs::path& path) {
  SstFileReader file{Options()};
  need(index_tag(path)==2,"compressed index");
  begin();
  Status open=file.Open(path.string());
  Status walk=open.ok() ? file.VerifyChecksum() : open;
  if (solo) corrupt(walk); else check(walk);
  std::cout << "default-index tag=2 Open=" << int(open.code()) << " VerifyChecksum="
            << (open.ok()?std::to_string(walk.code()):"skipped");
  finish(true);
}

static std::string first_block(const fs::path& path) {
  SstFileReader file{Options()};
  check(file.Open(path.string()));
  check(file.VerifyChecksum());
  auto prop=file.GetTableProperties();
  need(prop->num_data_blocks==1 && prop->data_size>5, "data block count");
  std::ifstream f(path,std::ios::binary);
  std::string bytes(prop->data_size,0);
  f.read(bytes.data(),bytes.size());
  need(f.good(),"short read");
  return bytes;
}

static void point(const fs::path& folder, unsigned v, bool compressed,
                  bool damaged, bool verify) {
  Options options;
  need(options.compression==kSnappyCompression, "read options");
  DB* db=nullptr;
  check(DB::OpenForReadOnly(options, folder.string(), &db));
  std::string got;
  ReadOptions r;
  r.fill_cache=false;
  r.verify_checksums=verify;
  begin();
  Status status=db->Get(r, "acct", &got);
  std::string outcome;
  if (damaged && verify) {
    need(status.IsCorruption() &&
         status.ToString().find("checksum mismatch")!=std::string::npos, status.ToString().c_str());
    outcome="checksum";
  } else if (compressed && solo) {
    corrupt(status);
    outcome="zlib-corruption";
  } else {
    check(status);
    need(got==value(v),"Get bytes");
    outcome="ok";
  }
  std::cout << "get v=" << v << " tag=" << (compressed?2:0)
            << " damage=" << damaged << " verify=" << verify << " status=" << outcome;
  finish(compressed && !(damaged && verify));
  delete db;
}

static void change_checksum(const fs::path& path, size_t pos, char c) {
  std::fstream file(path,std::ios::binary|std::ios::in|std::ios::out);
  file.seekp(pos);
  file.put(c);
  file.close();
  need(!file.fail(),"synthetic checksum edit");
}

static void inspect(const fs::path& dir, unsigned v) {
  auto folder=dir/std::to_string(v);
  auto zipped=folder/"zlib";
  auto path=sst(zipped);
  need(index_tag(path)==0,"plain index");
  auto z=first_block(path);
  auto p=first_block(sst(folder/"plain"));
  need(z[z.size()-5]==2 && p[p.size()-5]==0,"trailer tags");
  std::string plain=p.substr(0,p.size()-5);
  decode("sst",v,z.substr(0,z.size()-5),true,&plain);
  point(folder/"plain",v,false,false,true);
  point(zipped,v,true,false,true);
  point(zipped,v,true,false,false);
  change_checksum(path,z.size()-1,z.back()^1);
  point(zipped,v,true,true,true);
  point(zipped,v,true,true,false);
  change_checksum(path,z.size()-1,z.back());
  need(first_block(path)==z,"checksum restoration");
  if (v>=2) {
    // Simultaneous malformed prefix + invalid checksum, then repair only
    // the checksum. VerifyChecksum checks the physical block without inflating it.
    const auto n=z.size()-5;
    auto malformed=z;
    malformed.replace(0,5,5,char(0x80));
    for (size_t i=0;i<5;++i) change_checksum(path,i,malformed[i]);
    auto checksum=ComputeBuiltinChecksumWithLastByte(read_footer(path).checksum_type(),
                                                      malformed.data(),n,malformed[n]);
    need(DecodeFixed32(z.data()+n+1)!=checksum,"checksum collision");
    for (bool repaired : {false,true}) {
      if (repaired) {
        EncodeFixed32(malformed.data()+n+1,checksum);
        for (size_t i=n+1;i<z.size();++i) change_checksum(path,i,malformed[i]);
        need(first_block(path)==malformed,"repaired checksum");
      }
      DB* db=nullptr;
      check(DB::OpenForReadOnly(Options(),zipped.string(),&db));
      ReadOptions opts;
      opts.fill_cache=false;
      opts.verify_checksums=true;
      std::string got;
      begin();
      auto st=db->Get(opts,"acct",&got);
      if (repaired) corrupt(st);
      else need(st.IsCorruption() && st.ToString().find("checksum mismatch")!=std::string::npos,
                "checksum did not take priority");
      std::cout << "bad-prefix v=" << v << " repaired=" << repaired << " status="
                << (repaired?"zlib-corruption":"checksum");
      finish(false);
      delete db;
    }
    for (size_t i=0;i<5;++i) change_checksum(path,i,z[i]);
    for (size_t i=n+1;i<z.size();++i) change_checksum(path,i,z[i]);
    need(first_block(path)==z,"prefix restoration");
  }
}

static void boundary() {
  const std::string abc="ABC", empty;
  const std::string raw("\x73\x74\x72\x06\x00",5);
  decode("empty-legacy",0,"",true,nullptr);
  decode("legacy",1,raw,true,&abc);
  for (auto n : {819,820,4096}) {
    decode("legacy-page",1,raw+std::string(n-raw.size(),'x'),true,&abc);
  }
  decode("empty-prefix",2,"",false,nullptr);
  decode("short",2,"\x80",false,nullptr);
  decode("sixth",3,std::string("\x83\x80\x80\x80\x80\0",6)+raw,false,nullptr);
  decode("fifth-high",4,std::string("\x83\x80\x80\x80\x10",5)+raw,true,&abc);
  decode("overlong",4,std::string("\x83\0",2)+raw,true,&abc);
  decode("zero-empty",5,std::string("\0\x03\0",3),true,&empty);
  decode("zero-grow",5,std::string(1,0)+raw,true,&abc);
  decode("small-grow",5,"\x01"+raw,true,&abc);
  decode("large",5,"\x32"+raw,true,&abc);
  decode("trailing",5,"\x03"+raw+"trailing",true,&abc);
  decode("truncated",5,"\x03"+raw.substr(0,3),true,nullptr);
  decode("reserved",5,"\x03\x07",true,nullptr);
  decode("dictionary",5,"\x03"+raw,true,&abc,true);
  if (solo) decode("max-u32",5,"\xff\xff\xff\xff\x0f"+raw,true,nullptr);
}

int main(int argc, char** argv) {
  need(argc==3,"mode and fresh fixture directory");
  std::string mode=argv[1];
  solo=mode=="solo";
  need(solo||mode=="hosted"||mode=="generate","mode");
  need(std::string(zlibVersion())=="1.3.1" && Zlib_Supported(), "zlib identity");
  if (mode=="generate") {
    generate(argv[2]);
    return 0;
  }
  std::cout << "mode=" << mode << " Zlib_Supported=" << Zlib_Supported()
            << " version=" << zlibVersion() << '\n';
  test_index(sst(fs::path(argv[2])/"with-index"));
  std::cout << "expected-status=Corruption: Corrupted compressed block contents: Zlib\n";
  callback_test();
  boundary();
  for (unsigned v=0;v<=5;++v) inspect(argv[2],v);
#ifdef TRACE
  std::cout << "verified ABI zero=112 bits=-14 version=1.3.1 initializer="
            << (solo?Z_STREAM_ERROR:Z_OK) << '\n';
#endif
}
