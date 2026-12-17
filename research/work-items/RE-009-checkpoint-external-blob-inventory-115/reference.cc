#include "rocksdb/db.h"
#include "rocksdb/metadata.h"
#include "rocksdb/utilities/checkpoint.h"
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
#include <map>

using Files = std::map<uint64_t, std::pair<std::string, uint64_t>>;

static Files live_blobs(DB& database) {
  std::vector<LiveFileStorageInfo> files;
  check(database.GetLiveFilesStorageInfo(LiveFilesStorageInfoOptions(), &files));
  ColumnFamilyMetaData family;
  database.GetColumnFamilyMetaData(&family);
  Files result;
  for (const auto& f : files) {
    if (f.file_type != kBlobFile) continue;
    need(fs::path(f.relative_filename).extension() == ".blob");
    need(fs::file_size(fs::path(f.directory) / f.relative_filename) == f.size);
    need(result.emplace(f.file_number, std::make_pair(f.relative_filename, f.size)).second);
  }
  need(result.size() == family.blob_files.size());
  for (const auto& f : family.blob_files) {
    const auto item = result.at(f.blob_file_number);
    need(fs::path(item.first).filename() == fs::path(f.blob_file_name).filename());
    need(item.second == f.blob_file_size);
  }
  return result;
}
static void checkpoint(DB& database, const fs::path& path) {
  Checkpoint* raw = nullptr;
  check(Checkpoint::Create(&database, &raw));
  std::unique_ptr<Checkpoint> copier(raw);
  check(copier->CreateCheckpoint(path.string()));
}
static std::unique_ptr<DB> open_read_only(const fs::path& path, const Options& options) {
  DB* db = nullptr;
  check(DB::OpenForReadOnly(options, path.string(), &db));
  return std::unique_ptr<DB>(db);
}
static std::map<std::string, std::string> visible_values(DB& database) {
  std::unique_ptr<Iterator> iterator(database.NewIterator(ReadOptions{}));
  std::map<std::string, std::string> result;
  for (iterator->SeekToFirst(); iterator->Valid(); iterator->Next()) {
    need(result.emplace(iterator->key().ToString(), iterator->value().ToString()).second);
  }
  check(iterator->status());
  return result;
}

int main() {
  Workspace work;
  auto options = fixture_options();
  options.enable_blob_files = true;
  options.min_blob_size = 64;
  options.blob_file_size = 1024 * 1024;
  options.enable_blob_garbage_collection = true;
  options.blob_garbage_collection_age_cutoff = 1.0;
  const std::string a(257,'A'), b(511,'B'), replacement(389,'C');
  const auto origin = work.root / "origin";
  auto db = open_db(origin, options);
  check(db->Put({}, "a", a));
  check(db->Put({}, "b", b));
  check(db->Flush({}));
  const Files before = live_blobs(*db);
  need(before.size() == 1);
  const auto old_copy = work.root / "old";
  checkpoint(*db, old_copy);
  check(db->Put({}, "a", replacement));
  check(db->Delete({}, "b"));
  check(db->Flush({}));
  CompactRangeOptions compact;
  compact.bottommost_level_compaction = BottommostLevelCompaction::kForce;
  check(db->CompactRange(compact, nullptr, nullptr));
  const Files after = live_blobs(*db);
  need(!after.empty());
  for (const auto& entry : before) need(after.count(entry.first) == 0);
  const auto new_copy = work.root / "new";
  checkpoint(*db,new_copy);
  db.reset();
  {
    auto frozen = open_read_only(old_copy,options);
    need(live_blobs(*frozen) == before);
    const std::map<std::string, std::string> expected{{"a",a},{"b",b}};
    need(visible_values(*frozen) == expected);
  }
  {
    auto fresh = open_read_only(new_copy,options);
    need(live_blobs(*fresh) == after);
    const std::map<std::string, std::string> expected{{"a",replacement}};
    need(visible_values(*fresh) == expected);
  }
  // Set aside the only live blob in this disposable checkpoint. Depending on
  // the build, either opening or materializing its first value reports failure.
  fs::rename(old_copy / before.begin()->second.first, work.root / "held-aside.blob");
  DB* incomplete = nullptr;
  auto status = DB::OpenForReadOnly(options, old_copy.string(), &incomplete);
  std::unique_ptr<DB> checked(incomplete);
  if (status.ok()) {
    std::unique_ptr<Iterator> iterator(checked->NewIterator(ReadOptions{}));
    for (iterator->SeekToFirst(); iterator->Valid(); iterator->Next()) {
      (void)iterator->value();
    }
    status = iterator->status();
  }
  need(!status.ok());
  std::cout << "old-checkpoint blobs=" << before.size() << " matching-original-values=2\n"
            << "new-checkpoint blobs=" << after.size() << " replaced=1 absent=1 shared-blob-identities=0\n"
            << "missing-blob prevented complete read\n";
}
