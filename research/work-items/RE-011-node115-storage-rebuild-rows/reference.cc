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

// Deterministic fixtures with one-byte-distinct identities, not captured chain data.
std::string key(unsigned n) {
  std::string result = "Es";
  for (unsigned i=0; i<52; ++i) result += char(n+i);
  return result;
}
std::string word(unsigned n, unsigned marker) {
  std::string encoded(1, char(marker));
  if (marker == 0xc5) encoded += char(0);
  encoded += char(32);
  for (unsigned i=0; i<32; ++i) encoded += char(n+i);
  return encoded;
}
int main() {
  Workspace workspace;
  const auto path = workspace.root / "db";
  auto options = fixture_options();
  auto db = open_db(path, options);
  check(db->Put({}, "Er", "before"));
  check(db->Put({}, "Es", "no suffix"));
  check(db->Put({}, key(1), word(16, 0xc4)));
  check(db->Put({}, key(2), "bad header"));
  check(db->Put({}, key(3), word(24, 0xc4)));
  check(db->Put({}, key(4), word(64, 0xc4)));
  check(db->Put({}, key(5), word(128, 0xd9)));
  check(db->Put({}, key(6), word(65, 0xd9)));
  check(db->Put({}, "Et", "next namespace"));
  check(db->Flush({}));
  check(db->Put({}, key(1), word(80, 0xc5) + "tail"));
  check(db->Delete({}, key(3)));
  check(db->Flush({}));
  db.reset();
  DB* opened = nullptr;
  check(DB::OpenForReadOnly(options, path.string(), &opened));
  std::unique_ptr<DB> reopened(opened);
  std::unique_ptr<Iterator> it(reopened->NewIterator(ReadOptions{}));
  for (it->Seek("Es"); it->Valid(); it->Next())
    std::cout << hex(it->key()) << " " << hex(it->value()) << "\n";
  check(it->status());
}
