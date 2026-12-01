#include "rocksdb/db.h"
#include "rocksdb/utilities/options_util.h"
#include "rocksdb/convenience.h"
#include "rocksdb/table.h"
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

static Options fixture_options() {
  Options options;
  options.create_if_missing = true;
  options.compression = kNoCompression;
  options.disable_auto_compactions = true;
  return options;
}
static std::unique_ptr<DB> open_db(const fs::path& path, const Options& options) {
  DB* raw = nullptr;
  check(DB::Open(options, path.string(), &raw));
  return std::unique_ptr<DB>(raw);
}

static void configure(ColumnFamilyOptions& cf, size_t write_buffer, size_t block_size,
                      int restart_interval, uint32_t format_version) {
  BlockBasedTableOptions table;
  table.block_size = block_size;
  table.block_restart_interval = restart_interval;
  table.format_version = format_version;
  cf.table_factory.reset(NewBlockBasedTableFactory(table));
  cf.write_buffer_size = write_buffer;
}

int main(int argc, char** argv) {
  need(argc == 1 || argc == 2);
  Workspace workspace;
  const auto source = workspace.root / "db";
  auto options = fixture_options();
  configure(options, 4U << 20, 4096, 8, 4);
  auto db = open_db(source, options);
  ColumnFamilyOptions other(options);
  configure(other, 16U << 20, 32768, 32, 5);
  ColumnFamilyHandle* handle = nullptr;
  const std::string name = "history#aux";
  check(db->CreateColumnFamily(other, name, &handle));
  check(db->DestroyColumnFamilyHandle(handle));
  db.reset();
  std::string latest;
  check(GetLatestOptionsFileName(source.string(), Env::Default(), &latest));
  DBOptions db_options;
  std::vector<ColumnFamilyDescriptor> families;
  check(LoadLatestOptions(ConfigOptions(), source.string(), &db_options, &families));
  need(families.size() == 2);
  for (auto& cf : families) {
    const auto* table = cf.options.table_factory->GetOptions<BlockBasedTableOptions>();
    need(table != nullptr);
    std::cout << cf.name << ' ' << cf.options.write_buffer_size << ' ' << table->block_size
              << ' ' << table->block_restart_interval << ' ' << table->format_version << '\n';
  }
  if (argc == 2) {
    std::ifstream file(source / latest, std::ios::binary);
    need(file.good());
    std::ofstream capture(argv[1]);
    char bytes[64];
    while (file.read(bytes, sizeof(bytes)) || file.gcount()) {
      capture << hex(Slice(bytes, file.gcount())) << '\n';
    }
    need(file.eof() && capture.good());
  }
}
