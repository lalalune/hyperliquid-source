"""RE-002 (11389): rmp-serde Serialize of the order-book PriorityDequeEntry {t: Time, k: PriorityKey} and PriorityKey.

The harness serializes a level with `p: BTreeMap<PriorityKey, u64>` and `q: VecDeque<PriorityDequeEntry>`
through rmp_serde::to_vec_named (unmodified rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.229, chrono 0.4.38,
codegen-units 8). The serde-derived PriorityDequeEntry and PriorityKey serialize functions are compared with every uncompared node 115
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
                        r"hl_i11389_prio_deque_rmp\.\.(PriorityDequeEntry|PriorityKey)\$GT\$9serialize17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0].replace("hl_i11389_prio_deque_rmp", "harness")

CALLER = {0x4496850: 0x450BFF0, 0x5191920: 0x4FF25A0}
KEY_CALLERS = {0x4494BF0: (0x416FE4C, 0x4496943), 0x518FC40: (0x52EAE0C, 0x5191A13)}

# Differing-callee copy entries on main that the PriorityKey windows replace (kept as prior_candidate).
PRIOR = {
    0x4494BF0: {"id": "node115-dcopy-4494bf0", "start": 71912432, "end": 71912708, "target_body_sha256": "5262077f7b96d6cb2364cc42fcb6ae08e214f69b542bd032a1cb67d2cb67870e", "component": "action-wire", "label": "same compiled body as node115-alt-action-serialize-3c24ad0 (0x3c24ad0), but 1 of 8 callee/data referents differ: +0x7d 0x7b9b35->0x7d0a98. Concrete type not established"},
    0x518FC40: {"id": "node115-dcopy-518fc40", "start": 85523520, "end": 85523796, "target_body_sha256": "14e57a8f757a8b61988a64814303b9309f314eabf48c28e90c2dd3405cf56a07", "component": "action-wire", "label": "same compiled body as node115-i3912-ser-rmp0814-51a44a0 (0x51a44a0), but 1 of 8 callee/data referents differ: +0x7d 0x91e544->0x91e54c. Concrete type not established"},
}


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w in delta["windows"]:
        if w["start"] in KEY_CALLERS:
            w["label"] = ("serde_derive 1.0.229 <PriorityKey as Serialize>::serialize for &mut rmp_serde 1.3.0 Serializer "
                          "(order-book priority key, keys r = PriorityRate(u32), o = Oid(u64)), called from 0x%x and 0x%x "
                          "(0x%x)" % (KEY_CALLERS[w["start"]] + (w["start"],)))
            w["component"] = "orderbook"
            w.pop("dependency", None)
            w.pop("dependency_identity", None)
            w["source_kind"] = ("first-party type rebuild: serde-derived Serialize (rustc 1.95.0, rmp-serde 1.3.0, "
                                "rmp 0.8.14, codegen-units 8)")
            w["prior_candidate"] = dict(PRIOR[w["start"]])
            continue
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
