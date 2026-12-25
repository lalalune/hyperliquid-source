// MIT. Exercise the licensed writer, logical index iterator and table Get on
// independent synthetic files. No node code, runtime files or database state.
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>
#include <snappy.h>
#include "db/dbformat.h"
#include "file/random_access_file_reader.h"
#include "options/cf_options.h"
#include "rocksdb/file_system.h"
#include "rocksdb/sst_file_writer.h"
#include "rocksdb/table.h"
#include "table/block_based/block.h"
#include "table/block_based/reader_common.h"
#include "table/get_context.h"
#include "table/table_builder.h"
#include "table/table_reader.h"
#include "table/unique_id_impl.h"

using namespace ROCKSDB_NAMESPACE;
using std::string;
using std::unique_ptr;

void require(bool b, const string& text) {
  if (!b) { std::cerr << text << '\n'; std::exit(2); }
}
void check(const Status& s) { require(s.ok(), s.ToString()); }

string hex(Slice s) {
  string text = s.ToString(true);
  for (auto& c : text) if (c >= 'A' && c <= 'F') c += 'a' - 'A';
  return text.empty() ? "-" : text;
}

string session;
extern "C" string __wrap__ZN7rocksdb6DBImpl19GenerateDbSessionIdB5cxx11EPNS_3EnvE(Env*) {
  static uint64_t count;
  return session = EncodeSessionId(0x115, ++count);
}

struct File final : FSRandomAccessFile {
  const string& data;
  mutable std::vector<std::pair<uint64_t, size_t>> reads;
  explicit File(const string& s) : data(s) {}
  IOStatus Read(uint64_t offset, size_t n, const IOOptions&, Slice* result,
                char* scratch, IODebugContext*) const override {
    reads.emplace_back(offset, n);
    if (offset > data.size()) return IOStatus::IOError("synthetic past EOF");
    n = std::min(n, data.size() - offset);
    std::memcpy(scratch, data.data() + offset, n);
    *result = Slice(scratch, n);
    return IOStatus::OK();
  }
};

unsigned tag(const string& bytes, const BlockHandle& h) {
  return static_cast<unsigned char>(bytes.at(h.offset() + h.size()));
}
string logical(const string& bytes, const Footer& f, const BlockHandle& h) {
  require(h.offset() + h.size() + 5 <= bytes.size(), "stored block bounds");
  const char* payload = bytes.data() + h.offset();
  check(VerifyBlockChecksum(f.checksum_type(), payload, h.size(), "synthetic", h.offset()));
  if (tag(bytes, h) == 0) return string(payload, h.size());
  string out;
  require(tag(bytes, h) == 1 && snappy::Uncompress(payload, h.size(), &out),
          "Snappy contents");
  return out;
}

std::ofstream fixtures("fixtures.txt"), entries("entries.txt"), lookups("lookups.txt");

void run(const string& id, int version, int checksum, bool first = false,
         bool aligned = false) {
  Options opts;
  opts.db_host_id = "synthetic-sst-host-000115";
  BlockBasedTableOptions table;
  bool defaults = id == "default";
  if (!defaults) {
    table.index_block_restart_interval = 3;
    table.block_size = aligned ? 256 : 150;
    table.format_version = version;
    table.checksum = static_cast<ChecksumType>(checksum);
    table.enable_index_compression = version != 4;
    if (first) table.index_type = BlockBasedTableOptions::kBinarySearchWithFirstKey;
    if (aligned || version == 1) opts.compression = kNoCompression;
    table.block_align = aligned;
    opts.table_factory.reset(NewBlockBasedTableFactory(table));
  }
  std::map<string, string> rows;
  size_t count = defaults ? 15 : 10;
  for (size_t i = 0; i < count; ++i) {
    string key(1, i < 4 ? 'A' : char(0x80));
    key += string(26, 'p') + string(1, 0) + char(2 + 7 * i);
    size_t n = defaults ? 1010 : aligned ? 136 + i % 4 * 17 : 81 + i % 4 * 15;
    rows[key] = string(n - (i % 3) * 7, 'R') + string((i % 3) * 7, 'a' + i);
  }
  string name = id + ".sst";
  {
    SstFileWriter writer(EnvOptions(), opts);
    check(writer.Open(name));
    for (const auto& [key, value] : rows) check(writer.Put(key, value));
    check(writer.Finish());
  }
  std::ifstream file(name, std::ios::binary);
  string bytes((std::istreambuf_iterator<char>(file)), {});
  require(bytes.size() > 600 && bytes.size() < 10000, "file size");
  Footer footer;
  check(footer.DecodeFrom(bytes, 0));
  require(footer.format_version() == unsigned(version) && footer.checksum_type() == checksum,
          id + " footer profile");
  const auto& h = footer.index_handle();
  string index = logical(bytes, footer, h);

  EnvOptions env_opts(opts);
  ImmutableOptions immutable(opts);
  MutableCFOptions mutable_opts{ColumnFamilyOptions(opts)};
  TableReaderOptions to(immutable, mutable_opts.prefix_extractor, env_opts,
                        immutable.internal_comparator);
  to.largest_seqno = kMaxSequenceNumber;
  auto source = std::make_unique<File>(bytes);
  auto observer = source.get();
  auto reader = std::make_unique<RandomAccessFileReader>(std::move(source), name);
  unique_ptr<TableReader> tr;
  check(opts.table_factory->NewTableReader(to, std::move(reader), bytes.size(), &tr));
  auto props = tr->GetTableProperties();
  require(props->db_session_id == session && props->db_host_id == opts.db_host_id &&
          props->num_data_blocks > 1 && props->num_entries == rows.size(),
          id + " session, host, row count, data blocks");
  bool seq = !props->index_key_is_user_key;
  bool full = !props->index_value_is_delta_encoded;
  auto raw_kind = props->user_collected_properties.at("rocksdb.block.based.table.index.type");
  require(raw_kind.size() == 4 && DecodeFixed32(raw_kind.data()) == table.index_type,
          "index type property");
  fixtures << "sst " << id << " " << version << " " << checksum << " " << h.offset()
           << " " << h.size() << " " << tag(bytes, h) << " " << seq << " " << full << " "
           << unsigned(table.index_type) << " " << hex(bytes) << " " << hex(index) << '\n';

  Block block{BlockContents(Slice(index))};
  unique_ptr<IndexBlockIter> iter(block.NewIndexIterator(
      BytewiseComparator(), kDisableGlobalSequenceNumber, nullptr, nullptr, true,
      first, seq, full));
  std::map<uint64_t, uint64_t> handles;
  std::set<string> queries{"", "A", string(1, char(0x80)), string(1, char(0xff))};
  for (const auto& [key, value] : rows) {
    queries.insert(key);
    queries.insert(key + char(0));
    queries.insert(key.substr(0, key.size() - 1) + char(key.back() - 1));
  }
  for (iter->SeekToFirst(); iter->Valid(); iter->Next()) {
    auto v = iter->value();
    auto d = v.handle;
    string data = logical(bytes, footer, d);
    entries << "entry " << id << " " << handles.size() << " " << hex(iter->key())
            << " " << d.offset() << " " << d.size() << " " << tag(bytes, d) << " "
            << hex(v.first_internal_key) << " " << hex(data) << '\n';
    queries.insert(iter->user_key().ToString());
    require(handles.emplace(d.offset(), d.size()).second, "distinct handles");
  }
  check(iter->status());
  require(handles.size() == props->num_data_blocks, "index count");

  unsigned hits = 0, skipped = 0, multiple = 0, q = 0;
  for (const auto& key : queries) {
    SequenceNumber snapshot = q++ % 2 ? 0 : kMaxSequenceNumber;
    LookupKey lookup(key, snapshot);
    iter->Seek(lookup.internal_key());
    check(iter->status());
    string off = "-", size = "-";
    if (iter->Valid()) {
      auto v = iter->value();
      if (!v.first_internal_key.empty() &&
          BytewiseComparator()->Compare(key, ExtractUserKey(v.first_internal_key)) < 0) {
        ++skipped;
      } else {
        off = std::to_string(v.handle.offset());
        size = std::to_string(v.handle.size());
      }
    }

    PinnableSlice value;
    GetContext ctx(opts.comparator, nullptr, nullptr, nullptr, GetContext::kNotFound,
                   key, &value, nullptr, nullptr, nullptr, true, nullptr, nullptr);
    ReadOptions ro;
    ro.fill_cache = false;
    ro.verify_checksums = true;
    observer->reads.clear();
    check(tr->Get(ro, lookup.internal_key(), &ctx, nullptr, false));
    if (rows.count(key)) {
      require(ctx.State() == GetContext::kFound && value.ToString() == rows.at(key),
              id + " data hit " + hex(key));
      ++hits;
    } else {
      require(ctx.State() == GetContext::kNotFound, "unexpected row");
    }
    string reads, initial = "-";
    for (auto [pos, length] : observer->reads) {
      if (!handles.count(pos)) continue;
      require(length == handles.at(pos) + 5, "read includes trailer");
      if (reads.empty()) initial = std::to_string(pos);
      else reads += ",";
      reads += std::to_string(pos);
    }
    require(initial == off, id + " native first read " + initial + " vs " + off +
                            " key " + hex(key));
    if (reads.find(',') != string::npos) ++multiple;
    lookups << "query " << id << " " << hex(key) << " " << snapshot << " "
            << off << " " << size << " " << hex(value) << " "
            << (reads.empty() ? "-" : reads) << '\n';
  }
  require(!first || skipped > 0, "first key skip");
  std::cout << id << " v=" << version << " checksum=" << checksum << " session=" << session
            << " host=" << opts.db_host_id << " block=" << table.block_size
            << " restart=" << table.index_block_restart_interval
            << " compression=" << unsigned(opts.compression)
            << " compress_index=" << table.enable_index_compression
            << " align=" << aligned << " index_tag=" << tag(bytes, h)
            << " kind=" << unsigned(table.index_type) << " seq=" << seq << " full=" << full
            << " blocks=" << handles.size() << " queries=" << queries.size()
            << " hits=" << hits << " skips=" << skipped << " multiread=" << multiple << '\n';
}

int main() {
  run("default", 5, 4);
  int sums[] = {1, 0, 2, 3, 4, 1};
  for (int v = 0; v <= 5; ++v) run("v" + std::to_string(v), v, sums[v]);
  run("first", 5, 4, true);
  run("firstfull", 2, 2, true);
  run("align", 5, 4, false, true);
  require(fixtures.good() && entries.good() && lookups.good(), "fixture output");
}
