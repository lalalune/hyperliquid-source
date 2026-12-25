// MIT. Show why dictionary absence is an input precondition, even at ID zero.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <zstd.h>
#include <zdict.h>

static void require(bool ok) { if (!ok) std::abort(); }

int main(int argc, char** argv) {
    require(argc == 2);
    std::ifstream input(argv[1]);
    std::string line, name, label, data, hex;
    while (std::getline(input, line)) {
        std::istringstream row(line);
        row >> name >> label;
        if (name == "case" && label == "trained") {
            row >> data >> hex;
            break;
        }
    }
    std::vector<unsigned char> dictionary;
    for (size_t i = 0; i < hex.size(); i += 2)
        dictionary.push_back(std::stoul(hex.substr(i, 2), nullptr, 16));
    auto header = ZDICT_getDictHeaderSize(dictionary.data(), dictionary.size());
    require(!ZDICT_isError(header) && header >= 12 && header < dictionary.size());
    // The last twelve dictionary header bytes are the initial repeat offsets.
    // Use a copy with first distance 2 instead of the ordinary first distance 1.
    unsigned distance = 2;
    std::memcpy(dictionary.data() + header - 12, &distance, 4);
    // Window 1024, raw literals XYZ, one sequence with LL=3, OF=0, ML=0.
    // No ID field or checksum. The match takes the first repeat distance.
    const unsigned char frame[] = {
        0x28,0xb5,0x2f,0xfd,0,0,0x55,0,0,0x18,'X','Y','Z',1,0x54,3,0,0,1
    };
    auto context = ZSTD_createDCtx();
    require(context && !ZSTD_getDictID_fromFrame(frame, sizeof(frame)));
    for (bool supply : {false, true}) {
        char out[6];
        auto n = ZSTD_decompress_usingDict(context, out, sizeof(out), frame, sizeof(frame),
                         supply ? dictionary.data() : nullptr, supply ? dictionary.size() : 0);
        require(n == 6 && !std::memcmp(out, supply ? "XYZYZY" : "XYZZZZ", n));
        std::printf("%s ID=0 dictionary=%s header=%zu offset=%u decoded=%.*s\n",
                    ZSTD_versionString(), supply ? "yes" : "no", header,
                    supply ? 2 : 1, int(n), out);
    }
    ZSTD_freeDCtx(context);
}
