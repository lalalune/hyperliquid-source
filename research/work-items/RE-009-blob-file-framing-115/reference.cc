#include "db/blob/blob_log_format.h"
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "rocksdb/slice.h"
#include "rocksdb/status.h"

static void need(bool ok) { if (!ok) std::exit(1); }

static std::string hex(rocksdb::Slice s) { return s.ToString(true); }

int main() {
  using namespace rocksdb;
  for (bool ttl : {false, true}) {
    BlobLogHeader header(7, kNoCompression, ttl, {0, ttl ? 999 : 0});
    BlobLogRecord record;
    record.key = Slice("key",3); record.value = Slice("v\0x",3);
    record.key_size = record.key.size(); record.value_size = record.value.size();
    record.expiration = ttl ? 808 : 0;
    BlobLogFooter footer;
    footer.blob_count = 1; footer.expiration_range = header.expiration_range;
    std::string h, r, f;
    header.EncodeTo(&h); record.EncodeHeaderTo(&r); footer.EncodeTo(&f);
    std::string file = h + r + record.key.ToString() + record.value.ToString() + f;
    BlobLogHeader read_h; BlobLogRecord read_r; BlobLogFooter read_f;
    need(read_h.DecodeFrom(Slice(file.data(), 30)).ok());
    need(read_r.DecodeHeaderFrom(Slice(file.data()+30,32)).ok());
    read_r.key = Slice(file.data()+62,read_r.key_size);
    read_r.value = Slice(file.data()+62+read_r.key_size,read_r.value_size);
    need(read_r.CheckBlobCRC().ok());
    need(read_f.DecodeFrom(Slice(file.data()+file.size()-32,32)).ok());
    need(read_h.column_family_id==7 && read_f.blob_count==1 && read_r.expiration==record.expiration);
    read_r.value=Slice("v!x",3);
    need(read_r.CheckBlobCRC().IsCorruption());
    f[8]^=1; need(read_f.DecodeFrom(f).IsCorruption());
    std::cout << "ttl="<<read_h.has_ttl<<" cf="<<read_h.column_family_id<<" expiration="<<read_r.expiration
              <<" value_offset=65 file_bytes="<<file.size()<<" record_header="<<hex(r)<<"\n";
  }
}
