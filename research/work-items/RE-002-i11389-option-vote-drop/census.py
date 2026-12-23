"""RE-002 (11389): drop glue for Option<ValidatorL1VoteAction> (node 115 0x46e91d0, 20 B).

The harness keeps drop_in_place::<Option<ValidatorL1VoteAction>> (ValidatorL1VoteAction from
src/node115-alt-trading-action-deserialize) and the vote drop it tail-calls, next to the two companion drops that
RE-005-node115-wire-high-vote-drop uses so that the vote drop keeps its 82-byte shape. Each matching drop symbol is
compared with every uncompared node 115 FDE of the same length (the RE-002-i3929-pair-store-json-seq census):
--generate DEPS, --verify, --verify --rebuild (set CARGO_TARGET_DIR to a directory that may run build scripts).
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_option_vote_drop", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-i11389-option-vote-drop-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_i11389_option_vote_drop"]
census.SEQ = re.compile(r"^_ZN4core3ptr[0-9]+drop_in_place\$LT\$core\.\.option\.\.Option\$LT\$"
                        r"node115_alt_trading_action_deserialize\.\.vote_global\.\.ValidatorL1VoteAction"
                        r"\$GT\$\$GT\$17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0]


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w in delta["windows"]:
        w["label"] = ("core::ptr::drop_in_place::<Option<ValidatorL1VoteAction>>: None niche 0x8000000000000014 returns, "
                      "otherwise tail-jumps to the ValidatorL1VoteAction drop 0x46ee610; first slot of the 0xb0-byte "
                      "vtable at 0x64940f0 (0x%x)" % w["start"])
        w["component"] = "action-wire"
        w["dependency"] = "rust-core"
        w["dependency_identity"] = "rust-core:drop_in_place"
        w["source_kind"] = "rustc 1.95.0 drop glue for the decoder type (ThinLTO, codegen-units 16)"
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
