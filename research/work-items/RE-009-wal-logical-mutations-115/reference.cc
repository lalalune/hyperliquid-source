#include "rocksdb/db.h"
#include "db/write_batch_internal.h"
#include "rocksdb/write_batch.h"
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

struct Observer : WriteBatch::Handler {
  std::vector<std::string> rows;
  Status PutCF(uint32_t f, const Slice& k, const Slice& v) override {
    rows.push_back("put:" + std::to_string(f) + ":" + hex(k) + ":" + hex(v)); return Status::OK();
  }
  Status DeleteCF(uint32_t f, const Slice& k) override {
    rows.push_back("delete:" + std::to_string(f) + ":" + hex(k)); return Status::OK();
  }
  Status SingleDeleteCF(uint32_t f, const Slice& k) override {
    rows.push_back("single:" + std::to_string(f) + ":" + hex(k)); return Status::OK();
  }
  Status DeleteRangeCF(uint32_t f, const Slice& a, const Slice& b) override {
    rows.push_back("range:" + std::to_string(f) + ":" + hex(a) + ":" + hex(b)); return Status::OK();
  }
  Status MergeCF(uint32_t f, const Slice& k, const Slice& v) override {
    rows.push_back("merge:" + std::to_string(f) + ":" + hex(k) + ":" + hex(v)); return Status::OK();
  }
  void LogData(const Slice& v) override { rows.push_back("log:" + hex(v)); }
};
int main() {
  for (uint32_t cf : {0U, 300U}) {
    WriteBatch batch;
    WriteBatchInternal::SetSequence(&batch, 259);
    check(batch.PutLogData("start"));
    check(WriteBatchInternal::Put(&batch, cf, Slice("k\0", 2), Slice(std::string(129, 'X'))));
    check(WriteBatchInternal::Delete(&batch, cf, "gone"));
    check(WriteBatchInternal::SingleDelete(&batch, cf, "once"));
    check(batch.PutLogData(Slice("", 0)));
    check(WriteBatchInternal::Merge(&batch, cf, "sum", "+2"));
    check(WriteBatchInternal::DeleteRange(&batch, cf, "a", "z"));
    WriteBatch restored(batch.Data()); Observer visitor;
    check(restored.Iterate(&visitor));
    need(restored.Count()==5 && WriteBatchInternal::Sequence(&restored)==259 && visitor.rows.size()==7);
    std::cout << "bytes=" << hex(batch.Data()) << '\n';
    for (const auto& row : visitor.rows) std::cout << row << '\n';
  }
}
