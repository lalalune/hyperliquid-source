"""RE-002 (11389): alloc VecDeque<T>::spec_extend(vec::IntoIter<T>) for a 192-byte element (rustc 1.95.0 sysroot).

The harness extends a VecDeque<Item> with a Vec<Item>, where Item is a layout stand-in of 192 bytes whose only
drop is an Option<bytes::Bytes> (the element drop that #115's IntoIter drop 0x2823630 performs: vtable at +0x28,
drop slot +0x20). Codegen-units 8, ThinLTO, tikv-jemallocator 0.6.0. Each out-of-line SpecExtend::spec_extend
instance is compared with every uncompared node 115 FDE of the same length (the RE-002-i3929-pair-store-json-seq
census): --generate DEPS, --verify, --verify --rebuild (set CARGO_TARGET_DIR to a directory that may run build scripts).
"""

import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "psj_census_for_p04_vecdeque_extend", HERE.parent / "RE-002-i3929-pair-store-json-seq/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = "node115-p04-vecdeque-extend-"
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ["hl_p04_vecdeque_extend"]
census.SEQ = re.compile(r"^_ZN185_\$LT\$alloc\.\.collections\.\.vec_deque\.\.VecDeque\$LT\$T\$C\$A1\$GT\$\$u20\$as\$u20\$"
                        r"alloc\.\.collections\.\.vec_deque\.\.spec_extend\.\.SpecExtend\$LT\$T\$C\$alloc\.\.vec\.\.into_iter\.\.IntoIter"
                        r"\$LT\$T\$C\$A2\$GT\$\$GT\$\$GT\$11spec_extend17h[0-9a-f]{16}E(\.llvm\.[0-9]+)?$")
census.role = lambda symbol: re.split(r"17h[0-9a-f]{16}E", symbol)[0]

CALLERS = {0x248B4B0: (0x29A6C8D,), 0x57C3090: (0x560200D, 0x560609D)}


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w, r in zip(delta["windows"], records):
        w["label"] = ("alloc (rustc-1.95.0-sysroot; the element type is a layout-equivalent 192-byte representative holding "
                      "an Option<Bytes>) <VecDeque<T> as SpecExtend<T, vec::IntoIter<T>>>::spec_extend, called from %s (%#x)"
                      % (", ".join("%#x" % s for s in CALLERS[r["start"]]), r["start"]))
        w["component"] = "foundation"
        w["dependency"] = "rust-alloc"
        w.pop("dependency_identity", None)
        w["source_kind"] = "rustc 1.95.0 ThinLTO build over a packet stand-in element type (codegen-units 8)"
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
