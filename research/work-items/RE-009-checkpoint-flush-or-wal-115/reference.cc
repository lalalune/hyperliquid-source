#include "rocksdb/db.h"
#include "rocksdb/utilities/checkpoint.h"
#include "limits"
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
  for (bool flush : {true, false}) {
    auto options = fixture_options();
    auto path = workspace.root / (flush ? "flush-source" : "wal-source");
    auto copy = workspace.root / (flush ? "flush-copy" : "wal-copy");
    auto db = open_db(path, options);
    check(db->Put({}, "height", "before"));
    Checkpoint* raw = nullptr;
    check(Checkpoint::Create(db.get(), &raw));
    std::unique_ptr<Checkpoint> checkpoint(raw);
    uint64_t sequence = 0;
    check(checkpoint->CreateCheckpoint(copy.string(), flush ? 0 : UINT64_MAX, &sequence));
    need(sequence == 1);
    check(db->Put({}, "height", "after"));
    bool table = false, wal = false;
    for (const auto& entry : fs::directory_iterator(copy)) {
      table |= entry.path().extension() == ".sst";
      wal |= entry.path().extension() == ".log" && entry.file_size() > 0;
    }
    need(flush ? table : (!table && wal));
    DB* restored = nullptr;
    check(DB::OpenForReadOnly(options, copy.string(), &restored));
    std::unique_ptr<DB> recovered(restored);
    std::string value;
    check(recovered->Get({}, "height", &value)); need(value == "before");
    check(db->Get({}, "height", &value)); need(value == "after");
    std::cout << (flush ? "always-flush" : "retain-wal") << " table=" << table
              << " nonempty-wal=" << wal << " copy=before source=after\n";
  }
}
