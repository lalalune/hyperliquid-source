"""RE-002 (11389): <(u64, u64, u64) as ethers_core::abi::AbiEncode>::encode (node 115 0x44e6af0, 324 B).

The harness takes the address of the one tuple encoder (ethers-core 2.0.14, ethabi 18.0.0, ThinLTO,
codegen-units 3). The census (RE-002-i3929-pair-store-json-seq framework) compares the symbol with every
uncompared node 115 FDE of the same length: --generate DEPS, --verify, --verify --rebuild (set
CARGO_TARGET_DIR to a directory that may run build scripts).
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_u64x3_abi", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-i11389-u64x3-abi-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_i11389_u64x3_abi"]
census.SEQ = re.compile(r"^_ZN72_\$LT\$\$LP\$A\$C\$B\$C\$C\$RP\$\$u20\$as\$u20\$ethers_core\.\.abi\.\.codec\.\."
                        r"AbiEncode\$GT\$6encode17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0]


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w in delta["windows"]:
        w["label"] = ("ethers-core 2.0.14 <(u64, u64, u64) as AbiEncode>::encode: three Token::Uint in a 0x78-byte "
                      "Vec<Token>, ethabi encode, Token drops; one direct caller 0x421dc00 (%#x)" % w["start"])
        w["component"] = "foundation"
        w["dependency"] = "vendored-crates"
        w["dependency_identity"] = "vendored-crates:ethers-core"
        w["source_kind"] = "published-crate rebuild: rustc 1.95.0 ethers-core 2.0.14 monomorphization (ThinLTO, codegen-units 3)"
        w["boundary_basis"] = ("Complete node #115 .text FDE; same length and equal bytes outside the RELA fields of the "
                               "rebuilt symbol; direct call at 0x421dd15")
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
