#include "rocksdb/db.h"
#include "rocksdb/metadata.h"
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
  auto options = fixture_options();
  auto db = open_db(path, options);
  ColumnFamilyHandle* accounts = nullptr;
  check(db->CreateColumnFamily(ColumnFamilyOptions(options), "accounts", &accounts));
  for (auto* cf : {db->DefaultColumnFamily(), accounts}) {
    std::string first = cf->GetName() + "-a", last = cf->GetName() + "-z";
    check(db->Put({}, cf, first, "v"));
    check(db->Put({}, cf, last, "v"));
    check(db->Flush(FlushOptions(), cf));
  }
  std::vector<LiveFileMetaData> live;
  db->GetLiveFilesMetaData(&live);
  need(live.size() == 2 && live[0].file_number != live[1].file_number);
  for (auto* cf : {db->DefaultColumnFamily(), accounts}) {
    ColumnFamilyMetaData view;
    db->GetColumnFamilyMetaData(cf, &view);
    need(view.name == cf->GetName() && view.file_count == 1);
    const auto it = std::find_if(live.begin(), live.end(), [&](const auto& row) {
      return row.column_family_name == view.name;
    });
    need(it != live.end() && it->level == 0 && view.levels[0].files.size() == 1);
    const auto& entry = view.levels[0].files[0];
    need(entry.file_number == it->file_number && it->relative_filename == entry.relative_filename);
    need(fs::file_size(path / entry.relative_filename) == it->size);
    need(it->smallestkey == view.name + "-a" && it->largestkey == view.name + "-z");
    std::cout << view.name << " L0 " << it->smallestkey << ".." << it->largestkey
              << " number/name/size=matched\n";
  }
  check(db->DestroyColumnFamilyHandle(accounts));
}
