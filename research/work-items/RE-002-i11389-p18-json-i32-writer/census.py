"""RE-002 (11389): serde_json 1.0.154 compact i32 writer into a Vec<u8> (node 115 0x4670e90, 454 B).

The harness keeps write_i32(&mut Vec<u8>, i32) = serde_json::to_writer(buf, &n) out of line next to the i64/u64
writers of RE-002-node115-json-vec-integers-link (ThinLTO, codegen-units 16, overflow checks, itoa 1.0.11).
The census (RE-002-i3929-pair-store-json-seq framework) compares the symbol with every uncompared node 115 FDE
of the same length: --generate DEPS, --verify, --verify --rebuild (set CARGO_TARGET_DIR to a directory that may
run build scripts).
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_json_i32", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-i11389-json-i32-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_i11389_json_i32"]
census.SEQ = re.compile(r"^_ZN18hl_i11389_json_i329write_i3217h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0]


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w in delta["windows"]:
        w["label"] = ("serde_json 1.0.154 compact i32 writer into Vec<u8> (itoa digits, reserve, io::Error on growth "
                      "failure); called twice from 0x46f5570; harness write_i32 is a stand-in name (%#x)" % w["start"])
        w["component"] = "foundation"
        w["dependency"] = "vendored-crates"
        w["dependency_identity"] = "vendored-crates:serde_json"
        w["source_kind"] = "published-crate rebuild: rustc 1.95.0 serde_json 1.0.154 + itoa 1.0.11 (ThinLTO, codegen-units 16)"
        w["boundary_basis"] = ("Complete node #115 .text FDE; same length and equal bytes outside the RELA fields of the "
                               "rebuilt symbol; direct calls at 0x46f5bf4 and 0x46f6a33")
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
