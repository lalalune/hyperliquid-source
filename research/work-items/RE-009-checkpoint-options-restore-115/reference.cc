#include "rocksdb/db.h"
#include "rocksdb/utilities/options_util.h"
#include "rocksdb/convenience.h"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "rocksdb/slice.h"
#include "rocksdb/status.h"

static void need(bool ok) { if (!ok) std::exit(1); }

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

int main() {
  Workspace workspace;
  auto path = workspace.root / "db";
  auto options = fixture_options();
  options.write_buffer_size = 4 << 20;
  auto db = open_db(path, options);
  ColumnFamilyOptions second(options);
  second.write_buffer_size = 8 << 20;
  ColumnFamilyHandle* cf = nullptr;
  check(db->CreateColumnFamily(second, "accounts", &cf));
  check(db->DestroyColumnFamilyHandle(cf));
  db.reset();
  std::string latest;
  check(GetLatestOptionsFileName(path.string(), Env::Default(), &latest));
  need(latest.rfind("OPTIONS-", 0) == 0 && fs::is_regular_file(path / latest));
  DBOptions parsed;
  std::vector<ColumnFamilyDescriptor> families;
  check(LoadLatestOptions(ConfigOptions(), path.string(), &parsed, &families));
  need(families.size() == 2);
  for (const auto& cf : families) {
    const bool first = cf.name == "default";
    need(first || cf.name == "accounts");
    need(cf.options.write_buffer_size == (first ? 4U : 8U) * 1024 * 1024);
    std::cout << cf.name << " write_buffer_size=" << cf.options.write_buffer_size << '\n';
  }
}
