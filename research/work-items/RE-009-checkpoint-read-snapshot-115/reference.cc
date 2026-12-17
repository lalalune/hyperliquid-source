#include "rocksdb/db.h"
#include "rocksdb/snapshot.h"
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
  auto db = open_db(workspace.root / "db", fixture_options());
  check(db->Put({}, "balance", "first"));
  const Snapshot* pinned = db->GetSnapshot();
  need(pinned != nullptr && pinned->GetSequenceNumber() == 1);
  ReadOptions earlier;
  earlier.snapshot = pinned;
  auto verify = [&](const char* phase, const char* latest) {
    std::string value;
    check(db->Get(earlier, "balance", &value));
    need(value == "first");
    auto status = db->Get({}, "balance", &value);
    if (latest) { check(status); need(value == latest); }
    else { need(status.IsNotFound()); }
    std::cout << phase << " snapshot=first current=" << (latest ? latest : "absent") << '\n';
  };
  check(db->Put({}, "balance", "second"));
  verify("overwrite", "second");
  check(db->Flush(FlushOptions()));
  verify("first-flush", "second");
  check(db->Delete({}, "balance"));
  check(db->Flush(FlushOptions()));
  verify("delete-and-flush", nullptr);
  db->ReleaseSnapshot(pinned);
}
