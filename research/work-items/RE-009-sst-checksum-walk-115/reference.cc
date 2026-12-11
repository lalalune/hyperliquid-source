#include "rocksdb/db.h"
#include "rocksdb/sst_file_reader.h"
#include "rocksdb/sst_file_writer.h"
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

int main() {
  Workspace workspace;
  Options options;
  options.compression = kNoCompression;
  auto file = workspace.root / "sample.sst";
  const std::string marker = "table-verification-sentinel-2026";
  {
    SstFileWriter writer(EnvOptions(), options);
    check(writer.Open(file.string())); check(writer.Put("sample", marker)); check(writer.Finish());
  }
  auto verify = [&]() {
    SstFileReader reader(options);
    check(reader.Open(file.string()));
    return reader.VerifyChecksum();
  };
  check(verify());
  std::ifstream in(file, std::ios::binary);
  std::string bytes((std::istreambuf_iterator<char>(in)), {});
  in.close();
  const size_t pos = bytes.find(marker);
  need(pos != std::string::npos && bytes.find(marker, pos+1) == std::string::npos);
  auto replace = [&](char byte) {
    std::fstream out(file, std::ios::in | std::ios::out | std::ios::binary);
    out.seekp(static_cast<std::streamoff>(pos)); out.put(byte); out.close(); need(out.good());
  };
  replace(static_cast<char>(marker.front() ^ 1));
  auto changed = verify();
  need(changed.IsCorruption() && changed.ToString().find("checksum") != std::string::npos);
  replace(marker.front()); check(verify());
  std::cout << "original=OK changed-user-value=checksum-corruption restored=OK\n";
}
