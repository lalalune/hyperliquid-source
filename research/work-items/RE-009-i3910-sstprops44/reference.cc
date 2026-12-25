// MIT. Exercise a locally built public RocksDB library on synthetic SSTs.
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include "db/dbformat.h"
#include "file/random_access_file_reader.h"
#include "options/cf_options.h"
#include "rocksdb/file_system.h"
#include "rocksdb/options.h"
#include "rocksdb/table.h"
#include "table/block_based/block.h"
#include "table/block_based/block_based_table_reader.h"
#include "table/block_based/block_builder.h"
#include "table/table_builder.h"
#include "table/table_reader.h"

using namespace ROCKSDB_NAMESPACE;
using std::string;

static void require(bool ok) { if (!ok) std::abort(); }
static void check(const Status& s) { if (!s.ok()) { std::cerr << s.ToString() << '\n'; std::abort(); } }
static string unhex(const string& text) {
  string out;
  require(text.size()%2 == 0);
  for (size_t p = 0; p < text.size(); p += 2)
    out.push_back(char(std::stoul(text.substr(p,2),nullptr,16)));
  return out;
}

static void iterator_probe(uint64_t global) {
  InternalKey data("a",0,kTypeValue), sep("b",137,kTypeValue);
  BlockBuilder values(1), keys(1);
  values.Add(data.Encode(), "v");
  string encoded;
  IndexValue(BlockHandle(0,5),data.Encode()).EncodeTo(&encoded,true,nullptr);
  keys.Add(sep.Encode(), encoded);
  Block raw{BlockContents{values.Finish()}}, index{BlockContents{keys.Finish()}};
  std::unique_ptr<DataBlockIter> d(raw.NewDataIterator(BytewiseComparator(),global));
  std::unique_ptr<IndexBlockIter> i(index.NewIndexIterator(BytewiseComparator(),global,
      nullptr,nullptr,true,true,true,true));
  i->SeekToFirst(); d->SeekToFirst();
  require(i->Valid() && d->Valid());
  auto shown = global == kDisableGlobalSequenceNumber ? 0 : global;
  auto first = GetInternalKeySeqno(i->value().first_internal_key);
  auto stored = GetInternalKeySeqno(i->key());
  auto current = GetInternalKeySeqno(d->key());
  require(first==shown && current==shown && stored==137);
  InternalKey equal("a",shown,kValueTypeForSeek);
  d->Seek(equal.Encode());
  require(d->Valid());
  bool earlier=false;
  if (shown) {
    InternalKey below("a",shown-1,kValueTypeForSeek);
    d->Seek(below.Encode());
    earlier = d->Valid();
    require(!earlier);
  }
  std::cout << "# iterator " << global << " separator " << stored << " first " << first
            << " data " << current << " equal 1 earlier " << (shown?int(earlier):-1) << '\n';
}

static void table(const string& name, const string& mode, const string& file, uint64_t largest) {
  const string filename="synthetic.sst";
  { std::ofstream output(filename,std::ios::binary); output.write(file.data(),file.size()); require(output.good()); }
  Options opts;
  opts.table_factory.reset(NewBlockBasedTableFactory());
  ImmutableOptions immutable(opts);
  EnvOptions env(opts);
  FileOptions file_opts(env);
  std::unique_ptr<FSRandomAccessFile> handle;
  check(opts.env->GetFileSystem()->NewRandomAccessFile(filename,file_opts,&handle,nullptr));
  auto random = std::make_unique<RandomAccessFileReader>(std::move(handle),filename);
  TableReaderOptions options(immutable,opts.prefix_extractor,env,immutable.internal_comparator);
  options.largest_seqno=largest;
  std::unique_ptr<TableReader> reader;
  Status status=opts.table_factory->NewTableReader(options,std::move(random),file.size(),&reader);
  std::cout << name << " " << unsigned(status.code());
  if (status.ok()) {
    auto rep=static_cast<BlockBasedTable*>(reader.get())->get_rep();
    std::cout << " " << unsigned(rep->index_type) << " " << rep->index_key_includes_seq
              << " " << rep->index_value_is_full << " " << rep->global_seqno;
    if (auto prop=reader->GetTableProperties()) {
      std::cout << " " << prop->external_sst_file_global_seqno_offset << " "
                << (prop->comparator_name.empty() ? "-" : Slice(prop->comparator_name).ToString(true));
    } else std::cout << " - -";
    if (mode=="I") {
      ReadOptions options;
      std::unique_ptr<InternalIterator> it(reader->NewIterator(options,nullptr,nullptr,true,
                                           TableReaderCaller::kSSTFileReader));
      it->SeekToFirst(); check(it->status()); require(it->Valid());
      std::cout << " " << GetInternalKeySeqno(it->key()) << " " << unsigned(ExtractValueType(it->key()));
      it->Next(); check(it->status()); require(it->Valid());
      std::cout << " " << GetInternalKeySeqno(it->key()) << " " << unsigned(ExtractValueType(it->key()));
    }
  }
  std::cout << std::endl;
}

int main() {
  std::cout << "# bytewise " << BytewiseComparator()->Name() << " max " << kMaxSequenceNumber << '\n';
  for (uint64_t global : {uint64_t(0),uint64_t(42),uint64_t(kMaxSequenceNumber),uint64_t(kDisableGlobalSequenceNumber)})
    iterator_probe(global);
  string name, mode, largest, offset, size, limit, encoded;
  while (std::cin >> name >> mode >> largest >> offset >> size >> limit >> encoded) {
    if (mode!="R") table(name,mode,unhex(encoded),largest=="-"?kMaxSequenceNumber:std::stoull(largest));
  }
}
