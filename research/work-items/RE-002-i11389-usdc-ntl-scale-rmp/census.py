"""RE-002 (11389): rmp-serde field writer for the clearinghouse key usdc_ntl_scale.

The harness serializes a struct whose field usdc_ntl_scale serializes as the tuple struct
UsdcNtlScaleSerde(f64, u64) with the integer 0, through rmp_serde::to_vec_named (serde 1.0.229, codegen-units 8),
against the rmp 0.8.14 / rmp-serde 1.3.0 copies that RE-007-risk-settled-rmp/prepare.py writes to work/sr8-vendor
(two inline hints changed: write_f64 inline(always), serialize_newtype_struct inline(never)). Each out-of-line
Compound::serialize_field is compared with every uncompared node 115 FDE of the same length (the
RE-002-i3929-pair-store-json-seq census): --generate DEPS, --verify, --verify --rebuild (run prepare.py first and
set CARGO_TARGET_DIR to a directory that may run build scripts).
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_usdc_ntl_scale", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-i11389-usdc-ntl-scale-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_i11389_usdc_ntl_scale_rmp"]
census.SEQ = re.compile(r"^_ZN93_\$LT\$rmp_serde\.\.encode\.\.Compound\$LT\$W\$C\$C\$GT\$\$u20\$as\$u20\$"
                        r"serde_core\.\.ser\.\.SerializeStruct\$GT\$15serialize_field17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0].replace("hl_i11389_usdc_ntl_scale_rmp", "harness")


def key_of(node, start, end):
    """The msgpack key: lea rsi,[rip+X] followed by mov edx,LEN before the first write_str call."""
    code = node.code(start, end)
    i = code.index(b"\x48\x8d\x35")
    assert code[i + 7] == 0xBA
    dest = start + i + 7 + int.from_bytes(code[i + 3:i + 7], "little", signed=True)
    n = int.from_bytes(code[i + 8:i + 12], "little")
    return node.data[dest:dest + n].decode()


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    node = Node()
    for w in delta["windows"]:
        key = key_of(node, w["start"], w["end"])
        w["label"] = ("rmp_serde 1.3.0 Compound::serialize_field (struct map), key %s = [f64, 0] tuple struct, called once from the perp clearinghouse serializer 0x4481b40 "
                      "(serialize_f64 out of line, then write_uint 0) (0x%x)" % (key, w["start"]))
        w["component"] = "risk"
        w["dependency_identity"] = "vendored-crates:rmp-serde"
        w["source_kind"] = ("published-crate rebuild with two changed inline hints (RE-007-risk-settled-rmp/prepare.py; "
                            "rustc 1.95.0, rmp-serde 1.3.0, rmp 0.8.14, codegen-units 8)")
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
