"""Negative builds for RE-008-node115-l1map-entry-global-layouts callees (exploration, report only).

Rebuilds candidate.rs with other value types for the u32 and u64 maps and reports, for the three callees
0x38921e0, 0x388e7c0 and 0x3db0ea0, the built length, target length and differences outside relocation fields
over the common prefix. Variant "packet" is the committed build. No captured binary is executed.
"""
import re
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify as V  # noqa: E402

TARGETS = [("g_u32_u8", r"BTreeMap.*FromIterator.*from_iter", 0x38921E0),
           ("g_u64_q8", r"BTreeMap.*FromIterator.*from_iter", 0x388E7C0),
           ("g_u64_q8", r"vec\.\.spec_from_iter", 0x3DB0EA0)]
W_E3_ITEMS = ("pub struct W(", "pub enum E3 ", "pub fn up2(", "pub fn up3(")


def without_w_e3(bridge):
    """Drop W, E3 and their upstream from_iter instances (and the attribute line above each)."""
    lines = bridge.split("\n")
    keep = []
    for line in lines:
        if line.startswith(W_E3_ITEMS):
            keep.pop()
            continue
        keep.append(line)
    return "\n".join(keep)


def variant(name, cand, bridge):
    if name == "standin_u8_q8":
        cand = cand.replace("use bridge::{W, E3};", "").replace("E3", "u8").replace("W>", "[u64; 8]>").replace("&W", "&[u64; 8]")
        bridge = without_w_e3(bridge)
    elif name == "local_types_bool":
        cand = cand.replace("use bridge::{W, E3};", "HASH[derive(Clone)]\npub struct W(Option<u32>, [u64; 7]);\n").replace("E3", "bool")
        bridge = without_w_e3(bridge)
    elif name == "upstream_types_bool":
        cand = cand.replace("use bridge::{W, E3};", "use bridge::W;").replace("E3", "bool")
    return cand.replace("HASH", chr(35)), bridge


def main():
    data = V.load()
    fdes = {r["start"]: r for r in V.fde_extents(data)[1]}
    for name in ("standin_u8_q8", "local_types_bool", "upstream_types_bool", "packet"):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            pk = tmp / "pk"
            pk.mkdir()
            cand = (HERE / "candidate.rs").read_text().replace("../../../src/node115-base/src/l1_map.rs", str(V.FOUNDATION))
            cand, bridge = variant(name, cand, (HERE / "bridge.rs").read_text())
            (pk / "candidate.rs").write_text(cand)
            (pk / "bridge.rs").write_text(bridge)
            work = tmp / "build"
            work.mkdir()
            saved = V.HERE, V.CALLEES
            V.HERE, V.CALLEES = pk, []
            try:
                V.build(work, "candidate.rs")
            finally:
                V.HERE, V.CALLEES = saved
            secs = V.sections(work)
            for layout, pattern, start in TARGETS:
                entries = set()
                for user in ("_a", "_b"):
                    (obj,) = secs[".text." + layout + user]
                    entries |= {r["symbol"] for r in V.relocs(obj, ".text." + layout + user) if re.search(r"L1Map.*5entry", r["symbol"])}
                entry = V.extract(work, secs, entries.pop())
                called = sorted({r["symbol"] for r in entry[2] if re.search(pattern, r["symbol"])})
                _, code, rels, _, _ = V.extract(work, secs, called[0])
                body = data[V.va_off(data, start):V.va_off(data, fdes[start]["end"])]
                mask = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
                n = min(len(code), len(body))
                diffs = [i for i in range(n) if code[i] != body[i] and i not in mask]
                print(name, hex(start), "built", len(code), "target", len(body), "nonreloc_diffs_common_prefix", len(diffs),
                      "first", hex(diffs[0]) if diffs else None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
