"""RE-002 (11389): rmp-serde Serialize of the order-book PriorityDequeEntry {t: Time, k: PriorityKey}.

The harness serializes a level with `p: BTreeMap<PriorityKey, u64>` and `q: VecDeque<PriorityDequeEntry>`
through rmp_serde::to_vec_named (unmodified rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.229, chrono 0.4.38,
codegen-units 8). The serde-derived PriorityDequeEntry::serialize is compared with every uncompared node 115
FDE of the same length (the RE-002-i3929-pair-store-json-seq census): --generate DEPS, --verify,
--verify --rebuild (set CARGO_TARGET_DIR to a directory that may run build scripts).
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_prio_deque_entry", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-i11389-prio-deque-entry-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_i11389_prio_deque_rmp"]
census.SEQ = re.compile(r"^_ZN\d+hl_i11389_prio_deque_rmp\d+_\d+_\$LT\$impl\$u20\$serde_core\.\.ser\.\.Serialize\$u20\$for\$u20\$"
                        r"hl_i11389_prio_deque_rmp\.\.PriorityDequeEntry\$GT\$9serialize17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0].replace("hl_i11389_prio_deque_rmp", "harness")

CALLER = {0x4496850: 0x450BFF0, 0x5191920: 0x4FF25A0}


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w in delta["windows"]:
        w["label"] = ("serde_derive 1.0.229 <PriorityDequeEntry as Serialize>::serialize for &mut rmp_serde 1.3.0 "
                      "Serializer (order-book level deque entry, keys t = chrono NaiveDateTime, k = PriorityKey), "
                      "called from the VecDeque iterator fold 0x%x (0x%x)" % (CALLER[w["start"]], w["start"]))
        w["component"] = "orderbook"
        w.pop("dependency", None)
        w.pop("dependency_identity", None)
        w["source_kind"] = ("first-party type rebuild: serde-derived Serialize (rustc 1.95.0, rmp-serde 1.3.0, "
                            "rmp 0.8.14, chrono 0.4.38, codegen-units 8)")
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
