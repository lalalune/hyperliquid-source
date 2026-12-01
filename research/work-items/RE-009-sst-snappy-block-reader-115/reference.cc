#include "rocksdb/db.h"
#include "rocksdb/sst_file_writer.h"
#include "rocksdb/sst_file_reader.h"
#include "rocksdb/table.h"
#include "snappy.h"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "rocksdb/slice.h"
#include "rocksdb/status.h"

static void need(bool ok) { if (!ok) std::exit(1); }

static std::string hex(rocksdb::Slice s) { return s.ToString(true); }

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <unistd.h>
namespace fs = std::filesystem;
using namespace rocksdb;

// Every file in this probe belongs to this freshly created temporary tree.
struct Workspace {
  fs::path root;
  Workspace() {
    std::string pattern = (fs::temp_directory_path() / "rocks-check-XXXXXX").string();
    char* name = mkdtemp(pattern.data());
    need(name != nullptr);
    root = name;
  }
  ~Workspace() { std::error_code ec; fs::remove_all(root, ec); }
};
static void check(Status s) {
  if (!s.ok()) { std::cerr << s.ToString() << '\n'; std::exit(1); }
}

static std::string stored(const fs::path& file, CompressionType compression, const std::string& value) {
  Options options;
  options.compression = compression;
  BlockBasedTableOptions table;
  table.block_size = 1U << 20;
  options.table_factory.reset(NewBlockBasedTableFactory(table));
  SstFileWriter writer(EnvOptions(), options);
  check(writer.Open(file.string()));
  check(writer.Put("acct", value));
  check(writer.Put("acct-z", value.substr(3)));
  check(writer.Finish());
  SstFileReader reader(options);
  check(reader.Open(file.string()));
  check(reader.VerifyChecksum());
  std::unique_ptr<Iterator> it(reader.NewIterator(ReadOptions()));
  it->SeekToFirst(); need(it->Valid() && it->key() == "acct" && it->value() == Slice(value));
  it->Next(); need(it->Valid() && it->key() == "acct-z" && it->value() == Slice(value.substr(3)));
  it->Next(); check(it->status()); need(!it->Valid());
  auto props = reader.GetTableProperties();
  need(props->num_data_blocks == 1 && props->data_size >= 5);
  std::string block(props->data_size, '\0');
  std::ifstream input(file, std::ios::binary);
  need(static_cast<bool>(input.read(block.data(), block.size())));
  need(block[block.size() - 5] == compression);
  return block;
}
int main() {
  Workspace workspace;
  for (const int length : {80, 320, 1024}) {
    std::string value;
    for (int i = 0; i < length; i++) value += "aBcDeF"[i % 6];
    auto plain = stored(workspace.root / ("plain" + std::to_string(length)), kNoCompression, value);
    auto compressed = stored(workspace.root / ("compressed" + std::to_string(length)), kSnappyCompression, value);
    std::string out;
    need(snappy::Uncompress(compressed.data(), compressed.size()-5, &out));
    need(out == plain.substr(0, plain.size()-5));
    std::cout << "stored=" << hex(compressed) << " plain=" << hex(plain) << '\n';
  }
}
