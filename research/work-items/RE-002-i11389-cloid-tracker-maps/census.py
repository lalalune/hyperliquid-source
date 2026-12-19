"""RE-002 (11389): indexmap 2.7.1 and hashbrown 0.15.2 instances behind the client order id tracker.

The harness models the node #115 tracker as the state readers do (CloidTracker of SeqMap<User,
UserCloidTracker>, each tracker an Fx map oid to cloid plus a RandomState map cloid to oid) and
compares every indexmap or hashbrown function it builds with every uncompared #115 FDE of the same
length (the RE-002-i3929-pair-store-json-seq census): --generate DEPS, --verify, --verify --rebuild.
"""
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_cloid_tracker", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-i11389-cloidmap-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_i11389_cloid_tracker"]
census.SEQ = re.compile(r"^_ZN(8indexmap|9hashbrown)[0-9A-Za-z_$.]*17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")


def _role(symbol):
    plain = re.split(r"17h[0-9a-f]{16}E", symbol)[0]
    return "stand-in: " + plain if "hl_i11389_" in plain else plain


census.role = _role
MIN_BYTES = 32
_templates = census.templates


def _long_templates(deps):
    """Drop bodies shorter than MIN_BYTES: a 1-byte ret matches any empty function."""
    return {k: g for k, g in _templates(deps).items() if len(g[0][2]) >= MIN_BYTES}


census.templates = _long_templates

NAMES = [
    ("IndexMap$LT$K$C$V$C$S$GT$3get", "indexmap", "indexmap 2.7.1 IndexMap::get"),
    ("IndexMap$LT$K$C$V$C$S$GT$4hash", "indexmap", "indexmap 2.7.1 IndexMap::hash"),
    ("swap_remove_full", "indexmap", "indexmap 2.7.1 IndexMapCore::swap_remove_full"),
    ("insert_full", "indexmap", "indexmap 2.7.1 IndexMapCore::insert_full"),
    ("get_index_of", "indexmap", "indexmap 2.7.1 IndexMapCore::get_index_of"),
    ("or_default", "indexmap", "indexmap 2.7.1 Entry::or_default"),
    ("9hashbrown3raw21RawTable$LT$T$C$A$GT$4find", "hashbrown", "hashbrown 0.15.2 RawTable::find"),
]


def describe(symbol):
    for key, crate, text in NAMES:
        if key in symbol:
            return crate, text
    crate = "hashbrown" if symbol.startswith("_ZN9hashbrown") else "indexmap"
    return crate, crate + " " + re.split(r"17h[0-9a-f]{16}E", symbol)[0]


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w, r in zip(delta["windows"], records):
        crate, text = describe(r["source_symbol"])
        w["label"] = ("%s for the client order id tracker key types (stand-ins: H128 cloid, H160 user, "
                      "u64 oid; Rust names not established) (%#x)" % (text, r["start"]))
        w["dependency_identity"] = "vendored-crates:" + crate
        w["source_kind"] = "published-crate rebuild (rustc 1.95.0, indexmap 2.7.1, hashbrown 0.15.2)"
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
