#include "rocksdb/db.h"
#include "rocksdb/transaction_log.h"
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
  WriteBatch batch;
  check(batch.Put("a", "1")); check(batch.Put("b", "2")); check(batch.Put("c", "3"));
  check(db->Write({}, &batch)); check(db->Put({}, "d", "4"));
  for (SequenceNumber request : {1, 2, 3, 4}) {
    std::unique_ptr<TransactionLogIterator> it;
    check(db->GetUpdatesSince(request, &it));
    std::vector<std::pair<uint64_t, uint32_t>> seen;
    while (it->Valid()) {
      auto entry = it->GetBatch();
      seen.emplace_back(entry.sequence, entry.writeBatchPtr->Count());
      it->Next();
    }
    check(it->status());
    need(seen.size() == (request <= 3 ? 2U : 1U));
    need(seen.back() == std::make_pair(uint64_t{4}, uint32_t{1}));
    if (request <= 3) need(seen.front() == std::make_pair(uint64_t{1}, uint32_t{3}));
    std::cout << "request=" << request;
    for (auto [start, count] : seen) std::cout << " batch=" << start << "+" << count;
    std::cout << '\n';
  }
}
