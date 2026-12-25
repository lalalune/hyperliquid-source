// MIT. Synthetic-only tables and the public RocksDB 8.1.1 block decoder.
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include "rocksdb/db.h"
#include "rocksdb/table.h"
#include "rocksdb/sst_file_reader.h"
#include "table/format.h"
#include "util/compression.h"
#include "lz4.h"

using namespace ROCKSDB_NAMESPACE;
namespace fs = std::filesystem;

static void need(bool ok, const char* why) {
  if (!ok) { std::cerr << why << '\n'; std::exit(2); }
}
static void check(Status s) {
  if (!s.ok()) { std::cerr << s.ToString() << '\n'; std::exit(2); }
}
static std::string hex(const std::string& s) { return Slice(s).ToString(true); }
struct Block { std::string frame, footer; };

static Block save(const fs::path& dir, unsigned version, CompressionType tag,
                  const std::string& value) {
  Options writer;
  writer.create_if_missing = true;
  writer.compression = tag;
  writer.disable_auto_compactions = true;
  BlockBasedTableOptions table;
  table.format_version = version;
  table.checksum = version == 0 ? kCRC32c : kXXH3;
  table.block_size = 32768;
  writer.table_factory.reset(NewBlockBasedTableFactory(table));
  DB* db = nullptr;
  check(DB::Open(writer, dir.string(), &db));
  const std::string second = value.substr(3);
  check(db->Put(WriteOptions(), "acct", value));
  check(db->Put(WriteOptions(), "acct-z", second));
  check(db->Flush(FlushOptions()));
  check(db->Close());
  delete db;

  Options reader;
  need(reader.compression == kSnappyCompression, "expected default Snappy");
  check(DB::Open(reader, dir.string(), &db));
  std::string got;
  check(db->Get(ReadOptions(), "acct", &got));
  need(got == value, "default-options read");
  check(db->Get(ReadOptions(), "acct-z", &got));
  need(got == second, "default-options second read");
  check(db->Close());
  delete db;

  fs::path path;
  for (const auto& entry : fs::directory_iterator(dir)) {
    if (entry.path().extension() == ".sst") {
      need(path.empty(), "extra SST");
      path = entry.path();
    }
  }
  SstFileReader file(reader);
  check(file.Open(path.string()));
  check(file.VerifyChecksum());
  auto prop = file.GetTableProperties();
  need(prop->num_data_blocks == 1 && prop->num_entries == 2 &&
       prop->data_size > 5, "SST layout");
  std::ifstream in(path, std::ios::binary);
  Block b{std::string(prop->data_size, 0), std::string(version ? 53 : 48, 0)};
  in.read(b.frame.data(), b.frame.size());
  in.seekg(-static_cast<std::streamoff>(b.footer.size()), std::ios::end);
  in.read(b.footer.data(), b.footer.size());
  need(in.good() && b.frame[b.frame.size()-5] == tag, "stored tag");
  if (version) {
    need(static_cast<unsigned char>(b.footer[b.footer.size()-12]) == version,
         "footer format");
  }
  return b;
}

static bool decode(unsigned version, CompressionType tag, const std::string& input,
                   std::string& output) {
  UncompressionContext context(tag);
  UncompressionInfo info(context, UncompressionDict::GetEmptyDict(), tag);
  size_t len = 0;
  auto data = LZ4_Uncompress(info, input.data(), input.size(), &len,
                             GetCompressFormatForVersion(version));
  if (!data) return false;
  output.assign(data.get(), len);
  return true;
}

static void edge(const std::string& name, unsigned version,
                 std::initializer_list<unsigned char> bytes) {
  std::string input(bytes.begin(), bytes.end()), output;
  bool ok = decode(version, kLZ4Compression, input, output);
  std::cout << "edge " << name << ' ' << version << ' ' << hex(input) << ' '
            << (ok ? ("ok:" + hex(output)) : "reject") << '\n';
}

int main(int argc, char** argv) {
  need(argc == 2, "supply fresh directory");
  fs::path parent(argv[1]);
  need(fs::create_directory(parent), "fresh scratch directory");
  std::cerr << "LZ4 library " << LZ4_versionString() << '\n';
  for (unsigned v = 0; v <= 5; v++) {
    std::string value(144 + v * 37, 'Q');
    if (v % 2) {
      for (size_t i = 0; i < value.size(); ++i) value[i] = "abcdEF"[i % 6];
    }
    const auto prefix = parent / std::to_string(v);
    need(fs::create_directory(prefix), "fresh version");
    auto plain = save(prefix/"0", v, kNoCompression, value);
    for (auto tag : {kLZ4Compression, kLZ4HCCompression}) {
      auto block = save(prefix/std::to_string(tag), v, tag, value);
      auto payload = block.frame.substr(0, block.frame.size()-5);
      std::string decoded;
      need(decode(v, tag, payload, decoded), "native raw decode");
      need(decoded == plain.frame.substr(0, plain.frame.size()-5), "plain mismatch");
      std::cout << "sst " << v << ' ' << int(tag) << ' ' << hex(block.frame)
                << ' ' << hex(block.footer) << ' ' << hex(decoded) << '\n';
    }
  }
  std::cerr << "18 SSTs, 36 reopened point reads, 18 native checksum walks, 12 compressed blocks\n";
  edge("empty", 5, {0, 0});
  edge("short", 2, {3, 0x30, 'a', 'b', 'c'});
  edge("short-upper-bound", 2, {8, 0x30, 'a', 'b', 'c'});
  edge("short-limit", 2, {2, 0x30, 'a', 'b', 'c'});
  edge("legacy-short", 1, {3,0,0,0,1,2,3});
  edge("legacy-upper-word", 0, {3,0,0,0,1,2,3,4,0x30,'a','b','c'});
  edge("varint-high", 5, {0x83,0x80,0x80,0x80,0x10,0x30,'a','b','c'});
  edge("varint-six", 5, {0x83,0x80,0x80,0x80,0x80,0,0x30,'a','b','c'});
  edge("truncated", 2, {0x80});
  edge("bad-match", 5, {13,0x13,'a',2,0,0x50,1,2,3,4,5});
  edge("overlap", 5, {13,0x13,'a',1,0,0x50,1,2,3,4,5});
  edge("late-match", 5, {12,0x12,'a',1,0,0x50,1,2,3,4,5});
  edge("short-tail", 5, {13,0x14,'a',1,0,0x40,1,2,3,4});
  edge("literal-extension", 2, {15,0xf0,0,'a','b','c','d','e','f','g','h',
                                    'i','j','k','l','m','n','o'});
  edge("truncated-match", 3, {13,0x13,'a',1});
}
