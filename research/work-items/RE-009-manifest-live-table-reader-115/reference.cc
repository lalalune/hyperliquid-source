#include "rocksdb/db.h"
#include "db/version_edit.h"
#include "db/version_set.h"
#include "db/dbformat.h"
#include "rocksdb/metadata.h"
#include "rocksdb/utilities/checkpoint.h"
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

// Optional file captures contain real bytes whose DB IDs and timestamps vary between runs.
int main(int argc, char** argv) {
  Workspace ws;
  auto source = ws.root / "db", copy = ws.root / "cp";
  auto options = fixture_options(); options.atomic_flush = true;
  auto db = open_db(source, options);
  ColumnFamilyHandle* user=nullptr;
  check(db->CreateColumnFamily(ColumnFamilyOptions(options),"users",&user));
  for (auto value : {"v1","v2"}) {
    check(db->Put({}, "a",value)); check(db->Put({},user,"b",value));
    FlushOptions flush; flush.wait=true;
    check(db->Flush(flush,std::vector<ColumnFamilyHandle*>{db->DefaultColumnFamily(),user}));
  }
  check(db->CompactRange({}, nullptr,nullptr));
  Checkpoint* raw=nullptr;check(Checkpoint::Create(db.get(),&raw));
  std::unique_ptr<Checkpoint> cp(raw);check(cp->CreateCheckpoint(copy.string()));
  std::vector<LiveFileMetaData> meta;db->GetLiveFilesMetaData(&meta);
  check(db->DestroyColumnFamilyHandle(user));
  std::ifstream current(copy/"CURRENT");std::string name;std::getline(current,name);
  std::ifstream in(copy/name,std::ios::binary);
  std::string manifest((std::istreambuf_iterator<char>(in)),{});
  need(manifest.size()<32768);
  std::ofstream capture;if(argc==2)capture.open(argv[1]);
  size_t records=0;bool group=false,added=false,deleted=false;size_t pos=0;
  while(pos<manifest.size()){
    need(pos+7<=manifest.size());
    const size_t len=static_cast<unsigned char>(manifest[pos+4])+
        256U*static_cast<unsigned char>(manifest[pos+5]);
    need(manifest[pos+6]==1 && pos+7+len<=manifest.size());
    Slice payload(manifest.data()+pos+7,len);VersionEdit edit;check(edit.DecodeFrom(payload));
    added |= !edit.GetNewFiles().empty();deleted |= !edit.GetDeletedFiles().empty();
    group |= edit.IsInAtomicGroup();
    if(capture.is_open())capture<<"edit "<<(payload.empty() ? "-" : hex(payload))<<'\n';
    pos+=7+len;++records;
  }
  std::sort(meta.begin(),meta.end(),[](const auto& a,const auto& b){return a.file_number<b.file_number;});
  for(const auto& item:meta) {
    need(fs::is_regular_file(copy/item.relative_filename));
    if(capture.is_open())capture<<"table "<<(item.column_family_name=="default"?0:1)
             <<" "<<item.level<<" "<<item.file_number<<" "<<item.size<<'\n';
  }
  need(records && group && added && deleted && !meta.empty());
  std::cout<<"verified checkpoint manifest: additions, deletions, multiple families and atomic groups\n";
}
