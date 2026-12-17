#include "rocksdb/db.h"
#include "rocksdb/sst_file_writer.h"
#include "rocksdb/sst_file_reader.h"
#include "rocksdb/table.h"
#include "table/block_based/block.h"
#include "table/meta_blocks.h"
#include "table/format.h"
#include "util/coding.h"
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

int main(){
  Workspace workspace;
  for (int version : {2,3,4,5}) for (auto type : {BlockBasedTableOptions::kBinarySearch,
                                                    BlockBasedTableOptions::kBinarySearchWithFirstKey}) {
    auto options=fixture_options();
    BlockBasedTableOptions table;
    table.format_version=version;table.block_size=180;table.index_type=type;
    options.table_factory.reset(NewBlockBasedTableFactory(table));
    auto file=workspace.root/(std::to_string(version)+"-"+std::to_string(type)+".sst");
    SstFileWriter writer(EnvOptions(),options);check(writer.Open(file.string()));
    for(int i=0;i<40;++i){
      std::string key="entry-"+std::to_string(1000+i);check(writer.Put(key,std::string(53,'q')));
    }
    check(writer.Finish());
    SstFileReader reader(options);check(reader.Open(file.string()));check(reader.VerifyChecksum());
    auto props=reader.GetTableProperties();need(props->num_data_blocks>1);
    std::ifstream in(file,std::ios::binary);
    std::string bytes{std::istreambuf_iterator<char>(in),{}};
    Footer footer;check(footer.DecodeFrom(bytes,0,0x88e241b785f4cff7ULL));
    auto block=[&](BlockHandle h){need(h.offset()+h.size()+5<=bytes.size() && bytes[h.offset()+h.size()]==0);
      return Slice(bytes.data()+h.offset(),h.size());};
    Block meta{BlockContents(block(footer.metaindex_handle()))};
    std::unique_ptr<MetaBlockIter> directory(meta.NewMetaIterator());
    BlockHandle properties;check(FindMetaBlock(directory.get(),kPropertiesBlockName,&properties));
    Block physical{BlockContents(block(properties))};
    std::unique_ptr<MetaBlockIter> it(physical.NewMetaIterator());
    std::cout<<"format="<<version<<" oracle="<<(props->index_key_is_user_key==0)<<','<<(props->index_value_is_delta_encoded==0)
             <<','<<(DecodeFixed32(props->user_collected_properties.at(BlockBasedTablePropertyNames::kIndexType).data())==3);
    int found=0;
    for(it->SeekToFirst();it->Valid();it->Next()){
      const std::string key=it->key().ToString();
      if(key==TablePropertiesNames::kIndexKeyIsUserKey||key==TablePropertiesNames::kIndexValueIsDeltaEncoded||
         key==BlockBasedTablePropertyNames::kIndexType){std::cout<<" "<<key<<"="<<hex(it->value());++found;}
    }
    check(it->status());need(found==3);std::cout<<'\n';
  }
}
