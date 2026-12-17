#include "rocksdb/db.h"
#include "db/version_set.h"
#include "rocksdb/file_system.h"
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

int main() {
  Workspace workspace;
  const std::string db = workspace.root.string();
  for (const std::string contents : {"MANIFEST-000127\n", "/MANIFEST-3\n", "MANIFEST-0\n",
        "MANIFEST-18446744073709551615\n", "MANIFEST-18446744073709551616\n",
        "000127.sst\n", "MANIFEST-3", "MANIFEST-3\r\n", "MANIFEST-3\n\n"}) {
    std::ofstream out(workspace.root / "CURRENT", std::ios::binary);
    out << contents; out.close(); need(out.good());
    std::string path;
    uint64_t number = 0;
    auto result = VersionSet::GetCurrentManifestPath(db, FileSystem::Default().get(), &path, &number);
    const bool valid = contents == "MANIFEST-000127\n" || contents == "/MANIFEST-3\n"
                    || contents == "MANIFEST-0\n" || contents == "MANIFEST-18446744073709551615\n";
    need(valid ? result.ok() : result.IsCorruption());
    std::cout << "current=" << hex(contents);
    if (valid) {
      const auto name = contents.substr(0, contents.size()-1);
      need(path == db + "/" + name);
      std::cout << " manifest=" << number << " suffix=" << name;
    } else std::cout << " corruption";
    std::cout << '\n';
  }
}
