// MIT. Additional independent logical-index controls with internal sequence ties.
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <utility>
#include <vector>
#include "db/dbformat.h"
#include "db/lookup_key.h"
#include "rocksdb/table.h"
#include "rocksdb/table_properties.h"
#include "table/block_based/block.h"
#include "table/block_based/index_builder.h"
using namespace ROCKSDB_NAMESPACE;
using std::string;

void require(bool b) {
  if (!b) { std::cerr << "index sequence control failed\n"; std::exit(2); }
}
string hex(Slice s) {
  string text = s.ToString(true);
  for (auto& c : text) if (c >= 'A' && c <= 'F') c += 'a' - 'A';
  return text.empty() ? "-" : text;
}
void layouts() {
  BlockBasedTableOptions t;
  TableProperties p;
#define POSITION(obj, field) \
  std::cout << #obj "." #field << " " << (uintptr_t)&obj.field - (uintptr_t)&obj \
            << " " << sizeof(obj.field) << " " << uint64_t(obj.field) << '\n';
  POSITION(t, index_type)
  POSITION(t, checksum)
  POSITION(t, block_size)
  POSITION(t, index_block_restart_interval)
  POSITION(t, format_version)
  POSITION(t, enable_index_compression)
  POSITION(t, block_align)
  POSITION(p, index_key_is_user_key)
  POSITION(p, index_value_is_delta_encoded)
#undef POSITION
}

void run(unsigned version, bool first, unsigned interval) {
  InternalKeyComparator cmp(BytewiseComparator());
  BlockBasedTableOptions t;
  t.format_version = version;
  t.index_block_restart_interval = interval;
  if (first) t.index_type = BlockBasedTableOptions::kBinarySearchWithFirstKey;
  bool delta = version >= 4;
  auto builder = std::unique_ptr<IndexBuilder>(
      IndexBuilder::CreateIndexBuilder(t.index_type, &cmp, nullptr, delta, t));
  std::vector<std::pair<string, uint64_t>> values = {
      {"", 3}, {"a", 15}, {"a", 9}, {"a", 0}, {"a\1", 7}, {"b", 11},
      {"b", 1}, {string(1, char(0xff)), kMaxSequenceNumber}};
  std::vector<string> keys;
  for (const auto& [user, seq] : values) {
    string encoded;
    AppendInternalKey(&encoded, ParsedInternalKey(user, seq, kTypeValue));
    keys.push_back(encoded);
  }
  uint64_t end = 0;
  for (size_t i = 0; i < keys.size(); ++i) {
    auto key = keys.at(i);
    uint64_t size = i % 2 ? 15 : 91;
    BlockHandle h(end, size);
    builder->OnKeyAdded(key);
    Slice next;
    if (i + 1 < keys.size()) next = Slice(keys.at(i+1));
    builder->AddIndexEntry(&key, i+1 < keys.size() ? &next : nullptr, h);
    end += size + 5;
  }
  IndexBuilder::IndexBlocks raw;
  require(builder->Finish(&raw).ok() && builder->seperator_is_key_plus_seq());
  Block index{BlockContents(raw.index_block_contents)};
  auto iter = std::unique_ptr<IndexBlockIter>(index.NewIndexIterator(
      BytewiseComparator(), kDisableGlobalSequenceNumber, nullptr, nullptr, true,
      first, true, !delta));
  std::cout << "index " << version << " " << first << " " << interval << " "
            << end << " " << hex(raw.index_block_contents) << '\n';
  std::vector<uint64_t> snapshots = {0,1,2,3,6,7,8,9,10,11,14,15,16,kMaxSequenceNumber};
  std::vector<string> users = {"", "a", string("a\0",2), "a\1", "b", "c",
                               string(1, char(0xff)), string(2, char(0xff))};
  for (const string& user : users) {
    for (uint64_t seq : snapshots) {
      LookupKey lookup(user, seq);
      iter->Seek(lookup.internal_key());
      require(iter->status().ok());
      string offset = "-", size = "-";
      if (iter->Valid()) {
        auto v = iter->value();
        if (!first || BytewiseComparator()->Compare(user, ExtractUserKey(v.first_internal_key)) >= 0) {
          offset = std::to_string(v.handle.offset());
          size = std::to_string(v.handle.size());
        }
      }
      std::cout << "seek " << hex(user) << " " << seq << " " << offset << " " << size << '\n';
    }
  }
}

int main() {
  layouts();
  for (unsigned v : {2,3,4,5}) {
    for (bool first : {false,true}) run(v,first,3);
  }
}
