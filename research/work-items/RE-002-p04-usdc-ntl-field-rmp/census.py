"""RE-002 (11389): rmp-serde field writer for the key usdc_ntl_scale with an out-of-line value serializer.

The harness (harness/, MIT) serializes a struct-map State whose field usdc_ntl_scale has a hand-written Serialize
impl that writes the tuple struct UsdcNtlScaleSerde(f64, u64) with the integer 0, through an owned
rmp_serde::Serializer<Vec<u8>> with_struct_map (rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.229, ThinLTO, 64 codegen
units, jemalloc shim). Each out-of-line Compound::serialize_field is compared with every uncompared node 115 FDE of
the same length (the RE-002-i3929-pair-store-json-seq census): --generate DEPS, --verify, --verify --rebuild (set
CARGO_TARGET_DIR to a directory that may run build scripts).
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_p04_usdc_field", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-p04-usdc-ntl-field-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_p04_usdc_ntl_field"]
census.SEQ = re.compile(r"^_ZN93_\$LT\$rmp_serde\.\.encode\.\.Compound\$LT\$W\$C\$C\$GT\$\$u20\$as\$u20\$"
                        r"serde_core\.\.ser\.\.SerializeStruct\$GT\$15serialize_field17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")
_functions = census.functions
# The rlib's pre-LTO save-temps objects are LLVM bitcode; only the post-ThinLTO ELF objects carry machine code.
census.functions = lambda obj: _functions(obj) if obj[:4] == b"\x7fELF" else iter(())
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0].replace("hl_p04_usdc_ntl_field", "harness")


def key_of(node, start, end):
    """The msgpack key the target writes inline: fixstr marker byte, then two overlapping movabs stores."""
    code = node.code(start, end)
    i = code.index(bytes.fromhex("c6040e")) if bytes.fromhex("c6040e") in code else code.index(bytes.fromhex("c60431"))
    n = code[i + 3] & 0x1F
    imms = [code[j + 2:j + 10] for j in range(len(code) - 10) if code[j] in (0x48, 0x49) and 0xB8 <= code[j + 1] <= 0xBF]
    assert len(imms) == 2 and n == 14
    key = bytearray(n)
    key[6:14] = imms[0]
    key[0:8] = imms[1]
    return key.decode()


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    node = Node()
    for w in delta["windows"]:
        key = key_of(node, w["start"], w["end"])
        w["label"] = ("rmp_serde 1.3.0 Compound::serialize_field (struct map, Serializer<Vec<u8>>), key %s written inline, tail jump "
                      "to the out-of-line UsdcNtlScale value serializer ([f64, 0] tuple struct) (0x%x)" % (key, w["start"]))
        w["component"] = "risk"
        w["dependency_identity"] = "vendored-crates:rmp-serde"
        w["source_kind"] = ("published-crate rebuild, unmodified rmp-serde 1.3.0 / rmp 0.8.14 / serde 1.0.229 from the repository "
                            "vendor trees (rustc 1.95.0, ThinLTO, codegen-units 64, stand-in neighbouring fields)")
    return delta


BASE_DELTA = census.build_delta
verify, generate, sha, Node = census.verify, census.generate, census.sha, census.Node

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--generate", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    a = parser.parse_args()
    generate(a.generate) if a.generate else verify(a.rebuild)
