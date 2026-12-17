#include "rocksdb/db.h"
#include "rocksdb/transaction_log.h"
#include "db/write_batch_internal.h"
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

// Keep the complete oracle bytes, including all real checksums, in a short text fixture.
static void print_bytes(const std::string& bytes) {
  size_t i = 0, literal = 0;
  while (i < bytes.size()) {
    size_t end = i + 1;
    while (end < bytes.size() && bytes[end] == bytes[i]) ++end;
    if (end-i >= 12) {
      if (i > literal) std::cout << "literal " << hex(Slice(bytes.data()+literal, i-literal)) << '\n';
      std::cout << "repeat " << (end-i) << " " << hex(Slice(bytes.data()+i, 1)) << '\n';
      literal = end;
    }
    i = end;
  }
  if (literal < bytes.size()) std::cout << "literal " << hex(Slice(bytes.data()+literal, bytes.size()-literal)) << '\n';
}

using Entry = std::pair<std::string, std::string>;

static void exercise(const fs::path& path, const char* label, const std::vector<Entry>& entries) {
  auto db = open_db(path, fixture_options());
  WriteOptions writes;
  writes.sync = true;
  for (const auto& [key, value] : entries) check(db->Put(writes, key, value));

  std::string wal;
  for (const auto& entry : fs::directory_iterator(path)) {
    if (entry.path().extension() != ".log") continue;
    need(wal.empty());
    std::ifstream in(entry.path(), std::ios::binary);
    wal.assign(std::istreambuf_iterator<char>(in), {});
  }
  need(!wal.empty());
  std::unique_ptr<TransactionLogIterator> it;
  check(db->GetUpdatesSince(1, &it));
  uint64_t sequence = 0;
  for (const auto& [key, value] : entries) {
    need(it->Valid());
    const auto got = it->GetBatch();
    WriteBatch expected;
    check(expected.Put(key, value));
    WriteBatchInternal::SetSequence(&expected, ++sequence);
    need(got.writeBatchPtr->Data() == expected.Data());
    it->Next();
  }
  need(!it->Valid());
  check(it->status());
  std::cout << label << " records=" << entries.size() << " physical-bytes=" << wal.size() << '\n';
  print_bytes(wal);
}

int main() {
  Workspace workspace;
  exercise(workspace.root / "fragmented", "fragmented",
           {{"small", "ok"}, {"large", std::string(70000, 'Q')}});
  // The first encoded write leaves only three bytes for the next header.
  exercise(workspace.root / "padded", "padded",
           {{"x", std::string(32740, 'P')}, {"s", "A"}});
}
