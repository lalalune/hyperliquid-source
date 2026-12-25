// MIT. The fixture writes only synthetic keys. save() is the existing
// blocks41 helper for real SST creation, reopening and checksum verification.
#include "save.h"
#include <bzlib.h>

static bool expand(unsigned version, const std::string& payload, std::string& output) {
  size_t length = 0;
  auto owner = BZip2_Uncompress(payload.data(), payload.size(), &length,
                                GetCompressFormatForVersion(version));
  if (!owner) return false;
  output.assign(owner.get(), length);
  return true;
}

int main(int argc, char** argv) {
  need(argc == 2, "provide a fresh work directory");
  const fs::path parent(argv[1]);
  need(fs::create_directory(parent), "fresh scratch");
  std::cerr << "libbzip2 " << BZ2_bzlibVersion() << '\n';
  for (unsigned v = 0; v < 6; ++v) {
    auto root = parent / std::to_string(v);
    need(fs::create_directory(root), "version directory");
    std::string value(384 + 29 * v, 'Q');
    if (v % 2) {
      for (size_t i = 0; i < value.size(); ++i) value[i] = "eR.0112!9"[i % 9];
    }
    auto raw = save(root / "raw", v, kNoCompression, value);
    auto bz = save(root / "bz", v, kBZip2Compression, value);
    auto payload = bz.frame.substr(0, bz.frame.size() - 5);
    const auto expected = raw.frame.substr(0, raw.frame.size() - 5);
    std::string actual;
    need(expand(v, payload, actual) && actual == expected, "native BZip2 read");
    need(expand(v, payload + payload, actual) && actual == expected, "ignore next stream");
    auto body = payload.substr(payload.find("BZh"));
    need(!expand(0, "Q" + body.substr(1), actual), "bad magic");
    body[10] ^= 1; // block CRC, after the first six-byte marker
    need(!expand(1, body, actual), "bad CRC");
    body[10] ^= 1;
    need(expand(2, std::string(1, 5) + body, actual) && actual == expected, "growth from five");
    std::string upper;
    PutVarint32(&upper, expected.size() + 7);
    need(expand(2, upper + body, actual) && actual == expected, "larger hint");
    need(!expand(2, std::string(5, char(0x80)) + body, actual), "sixth size byte");
    std::cout << "sst " << v << " 3 " << hex(bz.frame) << ' ' << hex(bz.footer)
              << ' ' << hex(expected) << '\n';
  }
  std::cerr << "12 fresh SSTs, 24 default point reads, 12 checksum walks, 6 tag-3 payloads\n"
            << "Per fixture: first stream, magic, CRC, growth from 5, large hint, malformed varint passed\n";
}
