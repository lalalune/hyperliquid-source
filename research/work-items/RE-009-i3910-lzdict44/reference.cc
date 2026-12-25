// MIT. Exercise the licensed RocksDB wrapper and linked LZ4 on synthetic inputs.
#include <cstdlib>
#include <iostream>
#include <string>
#include "table/format.h"
#include "util/compression.h"
#include "lz4.h"
#include "lz4hc.h"

using namespace ROCKSDB_NAMESPACE;
using std::string;

static void need(bool ok) {
  if (!ok) {
    std::cerr << "fixture invariant failed\n";
    std::exit(2);
  }
}

static string hex(const string& s) {
  static const char digit[] = "0123456789abcdef";
  string out;
  for (unsigned char c : s) {
    out += digit[c >> 4];
    out += digit[c & 15];
  }
  return out.empty() ? "-" : out;
}

static unsigned nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  need(c >= 'a' && c <= 'f');
  return c - 'a' + 10;
}

static string bytes(const string& s) {
  if (s == "-") return {};
  need(s.size() % 2 == 0);
  string out;
  out.reserve(s.size()/2);
  for (size_t i = 0; i < s.size(); i += 2)
    out += char(nibble(s[i]) * 16 + nibble(s[i+1]));
  return out;
}

// The wrappers count real calls and check the frame and history forwarded by RocksDB.
struct SyntheticLz4Trace {
  string history, payload, block;
  const char* end = nullptr;
  int runs = 0, loads = 0, cap = -1, result = -1;
};
static SyntheticLz4Trace* trace;

extern "C" {
int __real_LZ4_setStreamDecode(LZ4_streamDecode_t*, const char*, int);
int __real_LZ4_decompress_safe_continue(LZ4_streamDecode_t*, const char*, char*, int, int);
int __wrap_LZ4_setStreamDecode(LZ4_streamDecode_t* s, const char* dict, int n) {
  need(trace && n > 0 && trace->history == string(dict,n));
  ++trace->loads;
  trace->end = dict+n;
  return __real_LZ4_setStreamDecode(s,dict,n);
}
int __wrap_LZ4_decompress_safe_continue(LZ4_streamDecode_t* s, const char* in, char* out,
                                         int n, int cap) {
  need(trace && n >= 0 && cap >= 0 && cap < 200000);
  need(trace->history.empty() || (trace->end && trace->end != out));
  need(size_t(n) <= trace->payload.size() &&
       string(in,n) == trace->payload.substr(trace->payload.size()-n));
  trace->block.assign(in, n);
  ++trace->runs;
  trace->cap = cap;
  return trace->result = __real_LZ4_decompress_safe_continue(s,in,out,n,cap);
}
}

// New valid streams from both compression APIs with separate history buffers.
static void generate() {
  for (int n : {128,4096,65534,65535,65536,65537,131075}) {
    string history;
    unsigned x = 726U;
    for (int i=0;i<n;++i) {
      x = x*1664525U+1013904223U;
      history += char(x>>24);
    }
    string tail = history.substr(n-89);
    string plain = tail + tail + tail + "complete";
    for (int tag : {4,5}) {
      string data(LZ4_compressBound(int(plain.size())), '\0');
      int count;
      if (tag == 4) {
        auto* stream = LZ4_createStream();
        need(stream && LZ4_loadDict(stream,history.data(),n) > 0);
        count = LZ4_compress_fast_continue(stream,plain.data(),data.data(),
                                           int(plain.size()),int(data.size()),1);
        LZ4_freeStream(stream);
      } else {
        auto* stream = LZ4_createStreamHC();
        need(stream != nullptr);
        LZ4_resetStreamHC_fast(stream,LZ4HC_CLEVEL_DEFAULT);
        need(LZ4_loadDictHC(stream,history.data(),n) > 0);
        count = LZ4_compress_HC_continue(stream,plain.data(),data.data(),
                                         int(plain.size()),int(data.size()));
        LZ4_freeStreamHC(stream);
      }
      need(count>0 && count<89);
      data.resize(count);
      std::cout << tag << ' ' << n << ' ' << hex(history) << ' '
                << hex(data) << ' ' << hex(plain) << '\n';
    }
  }
}

// Exercise the alternative prefixEnd == dest branch with the same raw
// block. Reserve a leading byte so the 65535-byte case also has 64 KiB
// mapped before the destination.
static void adjacent(const SyntheticLz4Trace& record, const char* logical) {
  if (!record.runs || record.history.empty()) return;
  string memory = "X"+record.history+string(size_t(record.cap)+1,'?');
  char* start = memory.data()+1;
  char* destination = start+record.history.size();
  auto* stream = LZ4_createStreamDecode();
  need(stream != nullptr);
  need(__real_LZ4_setStreamDecode(stream, start, int(record.history.size())) == 1);
  int n = __real_LZ4_decompress_safe_continue(stream, record.block.data(),
                                              destination, int(record.block.size()), record.cap);
  LZ4_freeStreamDecode(stream);
  if (record.result < 0) need(n < 0);
  else need(n == record.result && string(destination,n) == string(logical,n));
}

int main(int argc, char** argv) {
  if (argc == 2 && string(argv[1]) == "generate") {
    std::cerr << "native compressor " << LZ4_versionString() << '\n';
    generate();
    return 0;
  }
  need(argc == 1);
  unsigned version, tag;
  string id, dict, frame;
  while (std::cin >> id >> version >> tag >> dict >> frame) {
    need(version<=5 && (tag==4 || tag==5));
    SyntheticLz4Trace current{bytes(dict),bytes(frame)};
    trace = &current;
    UncompressionDict history(current.history, false);
    UncompressionContext ctx{CompressionType(tag)};
    UncompressionInfo info(ctx,history,CompressionType(tag));
    size_t len = 0;
    auto result = LZ4_Uncompress(info,current.payload.data(),current.payload.size(),&len,
                                 GetCompressFormatForVersion(version));
    trace = nullptr;
    need(current.runs<=1 && current.loads==(!current.history.empty() && current.runs));
    need(bool(result)==(current.result>=0));
    if (result) need(size_t(current.result)==len);
    adjacent(current, result.get());
    std::cout << id << ' ' << (result ? hex(string(result.get(),len)) : "reject") << ' '
              << current.loads << ' ' << current.runs << ' ' << current.cap << ' '
              << current.result << '\n';
  }
  need(std::cin.eof());
}
