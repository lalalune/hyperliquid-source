#include "file/filename.h"
#include "rocksdb/transaction_log.h"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "rocksdb/slice.h"
#include "rocksdb/status.h"

static void need(bool ok) { if (!ok) std::exit(1); }

int main() {
  using namespace rocksdb;
  struct Example { const char* name; FileType type; uint64_t number; };
  std::vector<Example> samples{{"CURRENT",kCurrentFile,0},{"IDENTITY",kIdentityFile,0},{"LOCK",kDBLockFile,0},
    {"MANIFEST-000127",kDescriptorFile,127},{"METADB-9",kMetaDatabase,9},{"OPTIONS-000128",kOptionsFile,128},
    {"OPTIONS-000128.dbtmp",kTempFile,128},{"000130.sst",kTableFile,130},{"000129.ldb",kTableFile,129},
    {"000131.blob",kBlobFile,131},{"000132.log",kWalFile,132},{"archive/000132.log",kWalFile,132},{"000133.dbtmp",kTempFile,133},
    {"1.sst",kTableFile,1},{"000001.sst",kTableFile,1},{"0000000001.sst",kTableFile,1},
    {"/000001.sst",kTableFile,1},{"MANIFEST-1",kDescriptorFile,1},{"MANIFEST-000001",kDescriptorFile,1},
    {"/archive/1.log",kWalFile,1}};
  for (const auto& item : samples) {
    uint64_t n=0; FileType t; WalFileType l=kAliveLogFile;
    need(ParseFileName(item.name,&n,&t,&l) && n==item.number && t==item.type);
    std::cout<<item.name<<" number="<<n<<" type="<<static_cast<int>(t);
    if(t==kWalFile) std::cout<<" archived="<<(l==kArchivedLogFile);
    std::cout<<"\n";
  }
  for (const char* name : {"MANIFEST-1.tmp","archive/000130.sst","log","123.sst.tmp","//000001.sst"}) {
    uint64_t n; FileType t; need(!ParseFileName(name,&n,&t)); std::cout<<name<<" unclassified\n";
  }
}
