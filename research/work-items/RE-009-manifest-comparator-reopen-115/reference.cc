#include "rocksdb/db.h"
#include "rocksdb/comparator.h"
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
  Options original = fixture_options();
  original.comparator = ReverseBytewiseComparator();
  {
    auto db = open_db(path, original);
    check(db->Put({}, "a", "1")); check(db->Put({}, "z", "2"));
    check(db->Flush(FlushOptions()));
  }
  DB* raw = nullptr;
  auto incompatible = DB::OpenForReadOnly(fixture_options(), path.string(), &raw);
  need(incompatible.IsInvalidArgument() && raw == nullptr);
  need(incompatible.ToString().find("does not match existing comparator") != std::string::npos);
  check(DB::OpenForReadOnly(original, path.string(), &raw));
  std::unique_ptr<DB> db(raw);
  std::unique_ptr<Iterator> it(db->NewIterator({}));
  it->SeekToFirst(); need(it->Valid() && it->key() == "z");
  it->Next(); need(it->Valid() && it->key() == "a");
  it->Next(); need(!it->Valid()); check(it->status());
  std::cout << "bytewise=InvalidArgument reverse=OK recovered-order=z,a\n";
}
