#!/usr/bin/env python3
"""Negative controls: each key instance built alone, as RE-001-vote-map-3bcbb10 built them.

Removes one of the two triggers from probe.rs, rebuilds with the packet flags and compares the
remaining dedup_by body with #115. With the (address, word) key alone, the crate inlines
drop_in_place::<Votes> into the 96-byte row drop glue, so dedup_by calls the row glue at row+0
instead of 0x3d88200 at row+0x20 and the body differs (negative). With the unit key the value
sits at row+0, so the unit-row body is equal either way (neutral, printed for the record).
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("vote_dedup_verify", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

UNIT = """pub fn collect_unit(m: BTreeMap<(), Votes>) -> L1Map<(), Votes> {
    L1Map::from_iter(m)
}
"""
KEY = """pub fn collect_key(m: BTreeMap<Key, Votes>) -> L1Map<Key, Votes> {
    L1Map::from_iter(m)
}
"""


def compare(name, code, relocations, node):
    start, end, _ = v.base.FUNCTIONS[name]
    target = node.read(start, end - start)
    masked = set()
    for at, _, _, _ in relocations:
        masked.update(range(at, at + 4))
    n = min(len(code), len(target))
    differ = sum(1 for i in range(n) if i not in masked and code[i] != target[i])
    callees = sorted(set(s.split("17h")[0][-60:] for _, _, _, s in relocations if "drop_in_place" in s))
    print(f"{name}: built {len(code)} B vs {end - start} B, {differ} bytes differ outside relocations; drop callee {callees}")
    return differ


def main():
    source = (HERE / "probe.rs").read_text()
    node = v.base.Node()
    differs = dict()
    for drop, keep, trig, name in ((UNIT, KEY, "collect_key", "dedup_by_vote_key_row96"),
                                   (KEY, UNIT, "collect_unit", "dedup_by_vote_unit_row64")):
        v.require(drop in source, "trigger text")
        v.TRIGGERS = {trig: name}
        found = v.build(source.replace(drop, "fn _unused() {}\n"))
        code, relocations = found[name]
        size = v.base.FUNCTIONS[name][1] - v.base.FUNCTIONS[name][0]
        differs[name] = compare(name, code, relocations, node) > 0 or len(code) != size
    v.require(differs["dedup_by_vote_key_row96"], "key row alone must differ")
    v.require(not differs["dedup_by_vote_unit_row64"], "unit row alone is expected equal (neutral)")
    print("key row built alone: rejected; unit row built alone: equal (neutral)")


if __name__ == "__main__":
    main()
