#include "rocksdb/db.h"
#include "rocksdb/utilities/debug.h"
#include "db/blob/blob_index.h"
#include "db/blob/blob_log_format.h"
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

int main() {
  Workspace ws;
  auto p = ws.root / "db";
  Options options = fixture_options();
  options.enable_blob_files = true;
  options.min_blob_size = 0;
  options.blob_compression_type = kNoCompression;
  auto db = open_db(p, options);
  std::string binary("A\0B", 3);
  check(db->Put({}, "one", binary));
  check(db->Put({}, "two", std::string(131, 'Y')));
  FlushOptions flush; flush.wait = true; check(db->Flush(flush));
  std::vector<KeyVersion> versions;
  check(GetAllKeyVersions(db.get(), "one", "two", 10, &versions));
  need(versions.size() == 2);
  uint64_t number=0; std::string file;
  for (const auto& entry : fs::directory_iterator(p)) {
    if (entry.path().extension() != ".blob") continue;
    need(file.empty());
    number = std::stoull(entry.path().stem().string());
    std::ifstream in(entry.path(), std::ios::binary);
    file.assign(std::istreambuf_iterator<char>(in), {});
  }
  need(!file.empty());
  std::cout << "file=" << number << " bytes=" << hex(file) << '\n';
  for (const auto& row : versions) {
    BlobIndex index; check(index.DecodeFrom(row.value));
    need(!index.IsInlined() && !index.HasTTL() && index.file_number() == number);
    ReadOptions read; read.verify_checksums = true;
    std::string value; check(db->Get(read, row.user_key, &value));
    need(value == file.substr(index.offset(),index.size()));
    std::cout << "key=" << hex(row.user_key) << " index=" << hex(row.value)
              << " value=" << hex(value) << '\n';
  }
}
