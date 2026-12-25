// MIT. Synthetic SSTs only. The in-memory read tracker and physical table
// setup follow the project's sstindex44 and sstvisibility44 reference probes.
#include <algorithm>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>
#include "db/dbformat.h"
#include "db/snapshot_impl.h"
#include "file/random_access_file_reader.h"
#include "file/writable_file_writer.h"
#include "options/cf_options.h"
#include "rocksdb/convenience.h"
#include "rocksdb/slice_transform.h"
#include "rocksdb/table.h"
#include "table/block_based/block.h"
#include "table/block_based/block_based_table_reader.h"
#include "table/block_based/block_builder.h"
#include "table/block_based/reader_common.h"
#include "table/get_context.h"
#include "table/table_builder.h"
#include "table/unique_id_impl.h"
#include "util/coding.h"

using namespace ROCKSDB_NAMESPACE;
using std::string;
using std::vector;
using std::unique_ptr;
using std::cout;
using std::to_string;
using BB = BlockBasedTableOptions;

static void require(bool yes, const string& why) {
  if (!yes) {
    std::cerr << "failure " << why << "\n";
    std::exit(2);
  }
}
static void check(Status s) { require(s.ok(), s.ToString()); }
static string hex(Slice s) { return s.empty() ? "-" : s.ToString(true); }

struct Input final : FSRandomAccessFile {
  const string& bytes;
  mutable vector<std::pair<uint64_t,size_t>> reads;
  explicit Input(const string& b) : bytes(b) {}
  IOStatus Read(uint64_t off, size_t n, const IOOptions&, Slice* result,
                char* scratch, IODebugContext*) const override {
    if (off > bytes.size()) return IOStatus::IOError("bounds");
    n = std::min(bytes.size() - off, n);
    reads.push_back({off, n});
    std::memcpy(scratch, bytes.data() + off, n);
    *result = Slice(scratch, n);
    return IOStatus::OK();
  }
};
static std::ofstream files("fixtures.txt"), rows("rows.txt"), queries("lookups.txt");
static std::ofstream blocks("blocks.txt"), seeks("seeks.txt"), aux("aux.txt");

struct Row {
  string key;
  SequenceNumber sequence;
  ValueType type;
  string value;
};

static vector<Row> points() {
  auto v=[](char c) { return string(14,c) + string("\0\200",2); };
  return {
    {string("\0",1),15,kTypeValue,"n"},
    {"aa",31,kTypeValue,v('a')},{"ab",0,kTypeValue,""},
    {"b",30,kTypeValue,v('B')},{"b",25,kTypeDeletion,""},
    {"b",21,kTypeValue,v('A')},{"b",13,kTypeSingleDeletion,""},
    {"b",11,kTypeValue,v('t')},{"b",8,kTypeValue,v('u')},
    {"b",6,kTypeValue,v('y')},{"b",4,kTypeValue,v('x')},
    {string("b\0",2),12,kTypeValue,v('n')},{"bc",13,kTypeValue,v('c')},
    {"be",20,kTypeDeletion,""},{"ca",15,kTypeValue,"C"},
    {"car",13,kTypeValue,"one"},{"cat",12,kTypeValue,"two"},
    {"cz",11,kTypeValue,"three"},{"g",9,kTypeDeletion,""},
    {"zebra",3,kTypeValue,"z"},{"zz",1,kTypeValue,"end"},
    {string("\200\377\375",3),8,kTypeValue,string("\0\200",2)},
    {string("\377",1),6,kTypeValue,"last"},
  };
}

static Slice raw(const string& bytes, BlockHandle h) {
  require(h.offset() + h.size() + 5 <= bytes.size(), "block bounds");
  require(bytes[h.offset() + h.size()] == 0, "raw block");
  return Slice(bytes.data() + h.offset(), h.size());
}
static void repair(string& bytes, BlockHandle h, ChecksumType checksum) {
  const char* p = bytes.data() + h.offset();
  EncodeFixed32(bytes.data() + h.offset() + h.size() + 1,
                ComputeBuiltinChecksum(checksum, p, h.size() + 1));
}

// No reader-side prefix object or hash options. Any table prefix object
// on Rep must have come from the stored table property.
struct Reader {
  static Options defaults() {
    Options opts;
    BB t;
    t.no_block_cache = true;
    opts.table_factory.reset(NewBlockBasedTableFactory(t));
    return opts;
  }
  Options options = defaults();
  ImmutableOptions imm{options};
  MutableCFOptions mut{ColumnFamilyOptions(options)};
  EnvOptions env{options};
  Input* input = nullptr;
  unique_ptr<TableReader> table;

  Status load(const string& bytes) {
    TableReaderOptions ro(imm, mut.prefix_extractor, env, imm.internal_comparator);
    ro.largest_seqno = kMaxSequenceNumber;
    auto file = std::make_unique<Input>(bytes);
    input = file.get();
    auto in = std::make_unique<RandomAccessFileReader>(std::move(file), "synthetic.sst");
    return options.table_factory->NewTableReader(ro, std::move(in), bytes.size(), &table);
  }
  auto rep() const { return static_cast<BlockBasedTable*>(table.get())->get_rep(); }

  struct Result {
    string state, seq, cls, value, reads;
    bool operator==(const Result& rhs) const {
      return state == rhs.state && seq == rhs.seq && cls == rhs.cls && value == rhs.value;
    }
  };
  Result lookup(const string& key, SequenceNumber sn, const SliceTransform* prefix = nullptr,
                bool total = false) {
    LookupKey needle(key, sn);
    SnapshotImpl snap{};
    snap.number_ = sn;
    ReadOptions ro;
    ro.snapshot = &snap;
    ro.fill_cache = false;
    ro.verify_checksums = true;
    ro.total_order_seek = total;
    Slice user(key);
    PinnableSlice value;
    SequenceNumber seq = 0;
    GetContext ctx(options.comparator, nullptr, nullptr, nullptr, GetContext::kNotFound,
                   user, &value, nullptr, nullptr, nullptr, true, nullptr, imm.clock, &seq);
    input->reads.clear();
    check(table->Get(ro, needle.internal_key(), &ctx, prefix, false));
    string offsets;
    const auto size = table->GetTableProperties()->data_size;
    for (auto [off,len] : input->reads) if (off < size) {
      require(off + len <= size && len >= 5, "data extent");
      if (!offsets.empty()) offsets += ",";
      offsets += to_string(off);
    }
    string state = ctx.State() == GetContext::kFound ? "hit" :
                   ctx.State() == GetContext::kDeleted ? "deleted" :
                   ctx.State() == GetContext::kNotFound ? "miss" : "bad";
    require(state != "bad", "plain point state");
    string cls = "-";
    if (state != "miss") {
      for (const auto& p : points())
        if (key == p.key && seq == p.sequence) cls = to_string(unsigned(p.type));
      require(cls != "-", "selected row");
    } else require(seq == kMaxSequenceNumber, "miss sequence");
    return {state, cls == "-" ? "-" : to_string(seq), cls, hex(value),
            offsets.empty() ? "-" : offsets};
  }
};

static void observe_data(const string& id, const string& bytes, BlockHandle h,
                         const std::set<string>& probes, bool expect_hash, bool detailed) {
  auto slice = raw(bytes, h);
  Block b{BlockContents(slice)};
  require(bool(b.IndexType()) == expect_hash, "annex type");
  uint16_t end = slice.size() - 4;
  DataBlockHashIndex map;
  if (b.IndexType()) map.Initialize(slice.data(), end, &end);
  blocks << "block " << id << " " << h.offset() << " " << h.size() << " "
         << b.NumRestarts() << " " << unsigned(b.IndexType()) << " " << end << "\n";
  if (!detailed) return;
  for (const auto& key : probes) {
    const auto hint = map.Valid() ? to_string(map.Lookup(slice.data(), end, key)) : "-";
    const auto sn = key == "b" ? 12 : kMaxSequenceNumber;
    LookupKey needle(key, sn);
    unique_ptr<DataBlockIter> it(b.NewDataIterator(BytewiseComparator(), kDisableGlobalSequenceNumber));
    bool may = it->SeekForGet(needle.internal_key());
    check(it->status());
    string actual = it->Valid() ? hex(it->key()) : "-";
    it->Seek(needle.internal_key());
    check(it->status());
    string lower = it->Valid() ? hex(it->key()) : "-";
    if (hint == "-" || hint == "254") require(may && actual == lower, "ordered fallback");
    seeks << "seek " << id << " " << h.offset() << " " << hex(key) << " " << sn << " "
          << hint << " " << may << " " << actual << " " << lower << "\n";
  }
}

static void observe_meta(const string& id, const string& bytes, const Footer& footer,
                         const string& name, bool challenge) {
  const auto meta = footer.metaindex_handle();
  Block b{BlockContents(raw(bytes, meta))};
  std::map<string,BlockHandle> by_name;
  unique_ptr<MetaBlockIter> iter(b.NewMetaIterator());
  for (iter->SeekToFirst(); iter->Valid(); iter->Next()) {
    Slice v = iter->value();
    BlockHandle h;
    check(h.DecodeFrom(&v));
    string key = iter->key().ToString();
    by_name[key] = h;
    aux << "handle " << id << " " << key << " " << h.offset() << " " << h.size() << "\n";
  }
  check(iter->status());
  require(by_name.count("rocksdb.hashindex.prefixes") && by_name.count("rocksdb.hashindex.metadata"),
          "hash side blocks");
  if (!challenge) return;
  auto verdict = [&](const string& label, const string& table, bool should_open, bool prefix) {
    Reader probe;
    auto status = probe.load(table);
    string state = status.ok() ? "ok" : status.IsCorruption() ? "corruption" : status.ToString();
    string read = "-", flag = "-";
    if (status.ok()) {
      flag = probe.rep()->table_prefix_extractor ? "1" : "0";
      require(flag == (prefix ? "1" : "0"), "table prefix " + label);
      auto hit = probe.lookup("b", 12);
      require(hit.state == "hit" && hit.seq == "11", "preserved hit " + label);
      read = hit.reads;
    }
    aux << "open " << id << " " << label << " " << state << " " << flag << " " << read << "\n";
    require(should_open ? status.ok() : status.IsCorruption(), "open " + label + " " + state);
  };
  string unknown = bytes;
  const auto props = by_name.at("rocksdb.properties");
  auto pos = unknown.find(name, props.offset());
  require(pos + name.size() <= props.offset() + props.size(), "prefix name position");
  unknown.at(pos) = 'z';
  repair(unknown, props, footer.checksum_type());
  verdict("unknown", unknown, true, false);
  for (string replacement : {"rocksdb.FixedPrefix.01","rocksdb.CappedPrefix.0","rocksdb.CappedPrefix.x"}) {
    string variant = bytes;
    require(replacement.size() == name.size(), "same size name");
    variant.replace(pos, name.size(), replacement);
    repair(variant, props, footer.checksum_type());
    const bool known = replacement.back() != 'x';
    const auto h = by_name.at("rocksdb.hashindex.prefixes");
    variant.at(h.offset() + h.size() + 1) ^= 1;
    verdict(replacement, variant, !known, known);
  }
  for (string suffix : {"prefixes","metadata"}) {
    const auto key = "rocksdb.hashindex." + suffix;
    const auto h = by_name.at(key);
    string missing = bytes;
    auto at = missing.find(key, meta.offset());
    require(at + key.size() <= meta.offset() + meta.size(), "aux key position");
    missing.at(at + key.size() - 1) = 'u';
    repair(missing, meta, footer.checksum_type());
    verdict("missing-" + suffix, missing, true, true);
    const auto pref = by_name.at("rocksdb.hashindex.prefixes");
    missing.at(pref.offset() + pref.size() + 1) ^= 1;
    verdict("missing-stale-" + suffix, missing, true, true);
    string zero = bytes;
    zero.at(at + key.size()) = zero.at(at + key.size() + 1) = 0;
    repair(zero, meta, footer.checksum_type());
    zero.at(pref.offset() + pref.size() + 1) ^= 1;
    verdict("null-stale-" + suffix, zero, true, true);
    string bad = bytes;
    bad.at(h.offset() + h.size() + 1) ^= 1;
    verdict("stale-" + suffix, bad, suffix == "metadata", true);
    bad = unknown;
    bad.at(h.offset() + h.size() + 1) ^= 1;
    verdict("unknown-stale-" + suffix, bad, true, false);
  }
}

static void run(const string& id, unsigned version, BB::IndexType index_kind, bool data_hash,
                size_t size, bool details = false) {
  const string filename = id + ".sst", cf = "default", session = EncodeSessionId(0x115,115);
  const bool hashed = index_kind == BB::kHashSearch;
  Options opts;
  opts.db_host_id = "synthetic-sst-host-000115";
  opts.compression = kNoCompression;
  if (hashed) opts.prefix_extractor.reset(NewCappedPrefixTransform(1));
  BB table;
  table.format_version = version;
  table.checksum = ChecksumType(std::max(1u, std::min(version,4u)));
  table.no_block_cache = true;
  table.enable_index_compression = false;
  table.block_size = size;
  table.block_restart_interval = 2;
  table.index_type = index_kind;
  if (data_hash) table.data_block_index_type = BB::kDataBlockBinaryAndHash;
  opts.table_factory.reset(NewBlockBasedTableFactory(table));
  ImmutableOptions imm(opts);
  MutableCFOptions mut{ColumnFamilyOptions(opts)};
  EnvOptions env(opts);
  FileOptions fo(env);
  IntTblPropCollectorFactories collectors;
  TableBuilderOptions build(imm,mut,imm.internal_comparator,&collectors,kNoCompression,
      mut.compression_opts,0,cf,-1,false,TableFileCreationReason::kMisc,0,0,
      "synthetic-hash-115",session,0,115);
  auto pt = points();
  {
    unique_ptr<FSWritableFile> f;
    check(imm.env->GetFileSystem()->NewWritableFile(filename,fo,&f,nullptr));
    WritableFileWriter output(std::move(f),filename,fo,imm.clock);
    unique_ptr<TableBuilder> builder(opts.table_factory->NewTableBuilder(build,&output));
    require(builder != nullptr, "table builder");
    for (const auto& row : pt) {
      InternalKey ik(row.key,row.sequence,row.type);
      builder->Add(ik.Encode(),row.value);
      check(builder->status());
      rows << "row " << id << " " << hex(row.key) << " " << row.sequence << " "
           << unsigned(row.type) << " " << hex(row.value) << "\n";
    }
    check(builder->Finish());
    check(output.Close());
  }
  std::ifstream file(filename, std::ios::binary);
  string bytes((std::istreambuf_iterator<char>(file)),{});
  require(bytes.size() > 400 && bytes.size() < 8192, "file size");
  Footer footer;
  check(footer.DecodeFrom(bytes,0));
  require(footer.format_version() == version && footer.checksum_type() == table.checksum, "footer");
  Reader reader;
  check(reader.load(bytes));
  auto props = reader.table->GetTableProperties();
  require(props && props->db_session_id == session && props->db_host_id == opts.db_host_id
      && props->db_id == "synthetic-hash-115" && props->num_entries == pt.size(), "properties");
  auto rep = reader.rep();
  require(rep->index_type == index_kind && bool(rep->table_prefix_extractor) == hashed, "policy");
  files << "sst " << id << " " << version << " " << unsigned(table.checksum)
        << " - " << pt.size() << " 0 " << hex(bytes) << "\n";
  if (hashed) observe_meta(id,bytes,footer,props->prefix_extractor_name,id == "both5");
  const auto h = footer.index_handle();
  Block index{BlockContents(raw(bytes,h))};
  unique_ptr<IndexBlockIter> iter(index.NewIndexIterator(BytewiseComparator(),
       kDisableGlobalSequenceNumber,nullptr,nullptr,true,index_kind == BB::kBinarySearchWithFirstKey,
       rep->index_key_includes_seq,rep->index_value_is_full));
  blocks << "index " << id << " " << h.offset() << " " << h.size() << " " << unsigned(index_kind)
         << " " << rep->index_key_includes_seq << " " << rep->index_value_is_full
         << " " << props->prefix_extractor_name << "\n";
  std::set<string> probes{"","a","abz","ac","bb","c","cm","d","f","yx","{",string("\377\0",2)};
  for (const auto& p : pt) probes.insert(p.key);
  uint64_t count = 0, offset = 0;
  for (iter->SeekToFirst(); iter->Valid(); iter->Next()) {
    const auto d = iter->value().handle;
    require(offset == d.offset(), "successive handles");
    observe_data(id,bytes,d,probes,data_hash,details);
    offset += d.size() + 5;
    ++count;
  }
  check(iter->status());
  require(count == props->num_data_blocks && offset == props->data_size, "data sequence");
  unsigned hits = 0, deleted = 0, misses = 0, narrower = 0, multiple = 0;
  unique_ptr<const SliceTransform> other(NewCappedPrefixTransform(2));
  for (const auto& key : probes) {
    std::set<SequenceNumber> snapshots{kMaxSequenceNumber};
    for (const auto& p : pt) if (key == p.key) {
      snapshots.insert(p.sequence);
      if (p.sequence) snapshots.insert(p.sequence - 1);
    }
    for (const auto sn : snapshots) {
      auto plain = reader.lookup(key,sn);
      auto matched = reader.lookup(key,sn,opts.prefix_extractor.get());
      auto changed = reader.lookup(key,sn,other.get());
      auto ordered = reader.lookup(key,sn,opts.prefix_extractor.get(),true);
      require(plain == matched && plain == changed && plain == ordered,
              "lookup " + id + "/" + hex(key) + "/" + to_string(sn));
      require(plain.reads == changed.reads && plain.reads == ordered.reads, "order");
      narrower += plain.reads != matched.reads;
      multiple += plain.reads.find(',') != string::npos;
      hits += plain.state == "hit";
      deleted += plain.state == "deleted";
      misses += plain.state == "miss";
      queries << "query " << id << " " << hex(key) << " " << sn << " "
              << plain.state << " " << plain.seq << " " << plain.cls << " " << plain.value
              << " 0 " << plain.state << " " << plain.seq << " " << plain.value
              << " " << plain.reads << "\n";
      if (plain.reads != matched.reads)
        aux << "narrow " << id << " " << hex(key) << " " << sn << " "
            << plain.reads << " " << matched.reads << "\n";
    }
  }
  cout << id << " bytes " << bytes.size() << " index " << unsigned(index_kind)
       << " data_hash " << data_hash << " blocks " << count << " hits " << hits << " deleted "
       << deleted << " misses " << misses << " changed_reads " << narrower
       << " multiple " << multiple << "\n";
}

static void names() {
  for (string name : {"", "nullptr", "rocksdb.Noop", "rocksdb.noop", "rocksdb.FixedPrefix.1",
                      "rocksdb.CappedPrefix.0", "rocksdb.FixedPrefix.01", "rocksdb.CappedPrefix.1234",
                      "rocksdb.FixedPrefix", "rocksdb.CappedPrefix.", "rocksdb.FixedPrefix.-1",
                      "fixed:8", "capped:256", "fixed:-1", "fixed:+2", "fixed:", "fixed:x",
                      "fixed.1", "capped:1k", "capped: 2", "noop", "id=rocksdb.Noop;",
                      "{id=rocksdb.Noop;}", "id = fixed:3", "id=capped:1;other=2",
                      "id=fixed:1;id=nullptr;", "id=unknown;id=capped:3", "capped:1;",
                      "rocksdb.CappedPrefix.18446744073709551615"}) {
    ConfigOptions config;
    std::shared_ptr<const SliceTransform> tr;
    const auto status = SliceTransform::CreateFromString(config,name,&tr);
    aux << "name " << hex(name) << " " << status.ok() << " " << bool(tr) << " "
        << (tr ? tr->AsString() : "-") << "\n";
  }
}
static void boundaries() {
  BB t;
  require(t.index_type == BB::kBinarySearch && t.data_block_index_type == BB::kDataBlockBinarySearch
      && t.data_block_hash_table_util_ratio == 0.75 && !Options().prefix_extractor, "defaults");
  cout << "defaults table " << unsigned(t.index_type) << " data " << unsigned(t.data_block_index_type)
       << " ratio " << t.data_block_hash_table_util_ratio << " version " << t.format_version << "\n";
  for (int count : {254,255}) {
    BlockBuilder builder(1,true,false,BB::kDataBlockBinaryAndHash);
    for (int i = 0; i < count; ++i) {
      InternalKey k(string(1,char(i)),1,kTypeValue);
      builder.Add(k.Encode(),"v");
    }
    Block block{BlockContents(builder.Finish())};
    require(block.NumRestarts() == unsigned(count) && bool(block.IndexType()) == (count == 254),
            "restart bound");
    const auto kind = block.IndexType();
    builder.Reset();
    InternalKey k("x",1,kTypeValue);
    builder.Add(k.Encode(),"v");
    Block after{BlockContents(builder.Finish())};
    require(after.IndexType() == kind, "sticky disable");
    cout << "restarts " << count << " type " << unsigned(kind)
         << " next " << unsigned(after.IndexType()) << "\n";
  }
  for (size_t target : {65535,65536,65537,65540}) {
    BlockBuilder builder(1,true,false,BB::kDataBlockBinaryAndHash);
    InternalKey key("x",1,kTypeValue);
    builder.Add(key.Encode(),string(target-25,'v'));
    require(target == builder.CurrentSizeEstimate(), "size estimate");
    Block block{BlockContents(builder.Finish())};
    require(bool(block.IndexType()) == (target <= 65536), "size bound");
    cout << "estimate " << target << " size " << block.size() << " type "
         << unsigned(block.IndexType()) << "\n";
  }
}
int main() {
  names();
  boundaries();
  for (unsigned i = 0; i <= 5; ++i)
    run("both"+to_string(i),i,BB::kHashSearch,true,132,i == 5);
  run("prefix",5,BB::kHashSearch,false,132,true);
  run("annex",5,BB::kBinarySearch,true,132);
  run("plain",5,BB::kBinarySearch,false,132);
  run("first",5,BB::kBinarySearchWithFirstKey,true,132);
  run("packed",5,BB::kHashSearch,true,4096,true);
  run("split",4,BB::kHashSearch,true,36);
  require(files && rows && blocks && queries && seeks && aux, "outputs");
}

