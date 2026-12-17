#include "rocksdb/db.h"
#include "rocksdb/metadata.h"
#include "table/meta_blocks.h"
#include "table/block_based/block.h"
#include "table/format.h"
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
  Workspace workspace;
  auto path = workspace.root / "ranges";
  auto opts = fixture_options();
  auto db = open_db(path, opts);
  for (char c = 'a'; c <= 'g'; ++c) {
    auto key = std::string(1, c);
    check(db->Put(WriteOptions(), key, key));
  }
  std::vector<const Snapshot*> snapshots{db->GetSnapshot()};
  check(db->DeleteRange(WriteOptions(), db->DefaultColumnFamily(), "a", "e"));
  snapshots.push_back(db->GetSnapshot());
  check(db->DeleteRange(WriteOptions(), db->DefaultColumnFamily(), "c", "g"));
  snapshots.push_back(db->GetSnapshot());
  check(db->Put(WriteOptions(), "d", "R"));
  snapshots.push_back(db->GetSnapshot());
  check(db->Flush(FlushOptions()));
  std::vector<LiveFileMetaData> files;
  db->GetLiveFilesMetaData(&files);
  need(files.size()==1);
  std::ifstream input(path / files.front().relative_filename, std::ios::binary);
  need(input.good());
  std::string bytes{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
  Footer footer;
  check(footer.DecodeFrom(bytes, 0, 0x88e241b785f4cff7ULL));
  auto stored = [&](const BlockHandle& handle) {
    need(handle.offset()+handle.size()+5<=bytes.size() && bytes[handle.offset()+handle.size()]==kNoCompression);
    return Slice(bytes.data()+handle.offset(),handle.size());
  };
  Block index{BlockContents(stored(footer.metaindex_handle()))};
  std::unique_ptr<MetaBlockIter> iter(index.NewMetaIterator());
  BlockHandle range;
  check(FindMetaBlock(iter.get(), kRangeDelBlockName, &range));
  std::cout << "range=" << hex(stored(range)) << '\n';
  for (auto* snapshot : snapshots) {
    ReadOptions read;
    read.snapshot=snapshot;
    std::cout << snapshot->GetSequenceNumber() << ' ';
    for (char key='a';key<='g';++key) {
      std::string value;
      auto s=db->Get(read,std::string(1,key),&value);
      if (s.IsNotFound()) std::cout<<'-';
      else {check(s);need(value.size()==1);std::cout<<value;}
    }
    std::cout<<'\n';
    db->ReleaseSnapshot(snapshot);
  }
}
