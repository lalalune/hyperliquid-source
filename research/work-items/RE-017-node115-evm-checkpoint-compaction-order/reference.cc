#include "rocksdb/db.h"
#include "rocksdb/c.h"
#include "type_traits"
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
  static_assert(std::is_same_v<decltype(&rocksdb_compact_range),
    void (*)(rocksdb_t*,const char*,size_t,const char*,size_t)>);
  Workspace ws;
  auto options=rocksdb_options_create();
  rocksdb_options_set_create_if_missing(options,1);
  rocksdb_options_set_disable_auto_compactions(options,1);
  char* error=nullptr; auto path=(ws.root/"db").string();
  auto db=rocksdb_open(options,path.c_str(),&error); need(db && !error);
  auto writes=rocksdb_writeoptions_create();
  auto flush=rocksdb_flushoptions_create(); rocksdb_flushoptions_set_wait(flush,1);
  for (const auto& value : {std::string("before"),std::string("after")}) {
    rocksdb_put(db,writes,"key",3,value.data(),value.size(),&error); need(!error);
    rocksdb_flush(db,flush,&error); need(!error);
  }
  rocksdb_compact_range(db,nullptr,0,nullptr,0);
  auto reads=rocksdb_readoptions_create(); size_t size=0;
  char* result=rocksdb_get(db,reads,"key",3,&size,&error);
  need(!error && result && std::string(result,size)=="after");
  std::cout << "bounds=null,null status_channel=void current_value=" << std::string(result,size) << '\n';
  rocksdb_free(result); rocksdb_readoptions_destroy(reads); rocksdb_flushoptions_destroy(flush);
  rocksdb_writeoptions_destroy(writes); rocksdb_close(db); rocksdb_options_destroy(options);
}
