#include "rocksdb/db.h"
#include "rocksdb/sst_file_reader.h"
#include "rocksdb/sst_file_writer.h"
#include "rocksdb/table.h"
#include "table/block_based/reader_common.h"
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

int main() {
  Workspace workspace;
  for (auto type : {kNoChecksum, kCRC32c, kxxHash, kxxHash64, kXXH3}) {
    for (size_t size : {3U, 257U}) {
      Options options;
      options.compression = kNoCompression;
      BlockBasedTableOptions table;
      table.checksum = type;
      options.table_factory.reset(NewBlockBasedTableFactory(table));
      auto file = workspace.root / (std::to_string(type) + "-" + std::to_string(size) + ".sst");
      SstFileWriter writer(EnvOptions(), options);
      check(writer.Open(file.string()));
      std::string value;
      for (size_t i = 0; i < size; ++i) value.push_back(static_cast<char>(33 + i % 91));
      check(writer.Put("acct", value));
      check(writer.Finish());

      SstFileReader reader(options);
      check(reader.Open(file.string()));
      check(reader.VerifyChecksum());
      auto props = reader.GetTableProperties();
      need(props->num_data_blocks == 1 && props->data_size >= 5);
      std::ifstream in(file, std::ios::binary);
      std::string block(props->data_size, '\0');
      need(static_cast<bool>(in.read(block.data(), block.size())));
      const size_t payload_size = block.size() - 5;
      need(block.find(value) < payload_size && block[payload_size] == kNoCompression);
      auto verify = [&]() { return VerifyBlockChecksum(type, block.data(), payload_size, "fixture.sst", 0); };
      check(verify());
      std::cout << "type=" << static_cast<int>(type) << " length=" << payload_size
                << " bytes=" << hex(block) << '\n';
      block[payload_size] ^= 1;
      if (type == kNoChecksum) check(verify()); else need(verify().IsCorruption());
      block[payload_size] ^= 1;
      block.back() ^= 1;
      need(verify().IsCorruption());
    }
  }
}
