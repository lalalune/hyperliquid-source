// Test only the already-accepted inputs through RocksDB's serialized block API.
#include <cstdlib>
#include <iostream>
#include <string>
#include "rocksdb/db.h"
#include "rocksdb/table.h"
#include "table/format.h"
#include "util/compression.h"
#include "options/cf_options.h"

using namespace ROCKSDB_NAMESPACE;
using std::string;

#ifdef ROCKSDB_ZSTD_DDICT
#error "reference expects raw dictionary"
#endif

static void check(bool ok, const char* why) {
  if (!ok) { std::cerr << why << '\n'; std::exit(2); }
}
static string unhex(const string& s) {
  if (s == "-") return {};
  check(s.size() <= 16000 && !(s.size() & 1), "input bound");
  string out;
  for (size_t i = 0; i < s.size(); i += 2)
    out.push_back(char(std::stoul(s.substr(i, 2), nullptr, 16)));
  return out;
}

static void admitted(const string& input, const string& dict, const string& expected,
                     CompressionType tag, unsigned version, size_t cap) {
  const char* ptr = input.data();
  size_t len = input.size();
  uint32_t size;
  check(compression::GetDecompressedSizeInfo(&ptr, &len, &size) &&
        size == cap && cap <= 8000 && len, "prefix");
  UncompressionContext context(tag);
  UncompressionDict dictionary(dict, true);
  UncompressionInfo info(context, dictionary, tag);
  // Gate the high-level call on a direct successful, bounded decode through
  // the same cached DCtx, with the very same serialized input and dictionary.
  string first(cap, 0);
  auto result = ZSTD_decompress_usingDict(context.GetZSTDContext(), first.data(), cap, ptr, len,
                                          dict.data(), dict.size());
  check(!ZSTD_isError(result) && result <= cap && result == expected.size() &&
        first.compare(0, result, expected) == 0, "low-level precondition");
  string wire = input + char(tag) + string(4, 0);
  ImmutableOptions options{Options()};
  BlockContents block(Slice("no result"));
  auto status = UncompressSerializedBlock(info, wire.data(), input.size(), &block, version, options, nullptr);
  check(status.ok() && block.own_bytes() && block.data.size() == result &&
        block.data.ToString() == expected, "RocksDB legacy block");
}

int main() {
  const CompressionType tags[] = {kZSTD, kZSTDNotFinalCompression};
  static_assert(kZSTD == 7 && kZSTDNotFinalCompression == 64 && kLatestFormatVersion == 5);
  unsigned writes = 0;
  for (auto tag : tags) for (bool prepared : {false, true}) {
    string dict = prepared ? "history:AbCdEfGh" : "";
    CompressionContext context(tag);
    CompressionOptions opts;
    CompressionDict dictionary(dict, tag, 3);
    check(bool(dictionary.GetDigestedZstdCDict()) == prepared, "writer dictionary");
    CompressionInfo info(opts, context, dictionary, tag, 0);
    for (unsigned version = 0; version <= 5; ++version) {
      string input(4096, 'z'), output;
      check(CompressData(input, info, GetCompressFormatForVersion(version), &output), "writer");
      // 4096 -> 80 20; the next 4 bytes are modern ZSTD_MAGICNUMBER.
      check(output.compare(0, 6, "\x80\x20\x28\xb5\x2f\xfd", 6) == 0, "writer magic");
      admitted(output, dict, input, tag, version, input.size());
      ++writes;
    }
    std::cout << "writer tag=" << int(tag) << " prepared=" << prepared
              << " versions=0..5 prefix=8020 magic=28b52ffd\n";
  }
  unsigned matched = 0, skipped = 0;
  string kind, name, body, dict, expected, verdict, scan, fcs, bound;
  int legacy, code;
  size_t cap;
  while (std::cin >> kind >> legacy >> name >> body >> dict >> cap >> verdict >>
         code >> expected >> scan >> fcs >> bound) {
    check(kind == "legacy" && legacy >= 1 && legacy <= 7, "fixture");
    if (verdict == "codec-error") { ++skipped; continue; }
    check(verdict == "ok" && code == 0, "positive");
    string input = unhex(body), d = unhex(dict), out = unhex(expected);
    for (auto tag : tags) for (unsigned version = 0; version <= 5; ++version) {
        admitted(input, d, out, tag, version, cap);
        ++matched;
    }
    std::cout << "accepted " << legacy << " " << name << " " << out.size()
              << " 12\n";
  }
  check(std::cin.eof() && writes == 24 && matched == 2304 && skipped == 122, "case count");
  std::cout << "PASS RocksDB " << ZSTD_versionNumber() << " legacy=" << matched
            << " modern=" << writes << " errors-skipped=" << skipped << '\n';
}
