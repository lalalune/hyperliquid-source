#include "rocksdb/db.h"
#include "rocksdb/sst_file_writer.h"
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
  auto options = fixture_options();
  auto db = open_db(workspace.root / "db", options);
  check(db->Put({}, "account", "before"));
  check(db->Flush(FlushOptions()));
  const auto* snapshot = db->GetSnapshot();
  need(snapshot != nullptr);
  auto external = (workspace.root / "external.sst").string();
  SstFileWriter writer(EnvOptions(), options);
  check(writer.Open(external));
  check(writer.Put("account", "ingested"));
  check(writer.Put("extra", "new-key"));
  check(writer.Finish());
  IngestExternalFileOptions ingestion;
  ingestion.snapshot_consistency = true;
  check(db->IngestExternalFile({external}, ingestion));
  need(db->GetLatestSequenceNumber() > snapshot->GetSequenceNumber());
  ReadOptions old; old.snapshot = snapshot;
  std::string value;
  check(db->Get(old, "account", &value)); need(value == "before");
  need(db->Get(old, "extra", &value).IsNotFound());
  check(db->Get({}, "account", &value)); need(value == "ingested");
  check(db->Get({}, "extra", &value)); need(value == "new-key");
  std::cout << "snapshot=before,absent current=ingested,new-key sequence-advanced=true\n";
  db->ReleaseSnapshot(snapshot);
}
