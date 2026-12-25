"""#3912 action-wire: switch tables (.rodata jump tables) of the alt-action serializer and deserializer builds.

Runs compare() and register() of RE-001-node115-decoder-switch-rodata/tables.py unchanged (the PC32 cells of each
relocated .rodata input section of a compiled function that equals a registered window outside its zero-filled
relocation fields are computed at the #115 addresses; the section must equal #115 without masks, both four-byte
shifts must differ and three bit flips must be seen), then objdump_check of that packet. Input: the build folders
of RE-011-i3912-action-wire-serializer-literals/build.sh (<out>/ser) and
RE-011-i3912-action-wire-deserializer-literals/build.sh (<out>/de). Sections that any registry file already covers
(both registry roots and all shards, as overlaps.py reads them) are left out before registering.
"""
import argparse
import bisect
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "decoder_switch_tables", HERE.with_name("RE-001-node115-decoder-switch-rodata") / "tables.py")
tables = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tables)
ROOT = tables.ROOT
FAMILY = "aw-alt-switch"
SER = ["ser/b" + k for k in ("u24", "u3", "u3-sep-inl", "u16-inl", "u4-sep", "u15", "u12", "u6", "u2",
                               "u7-inl", "u5-inl", "u4-inl", "u2-inl", "u3-sep")]
DE = ["de/bu24", "de/bu16", "de/bu5", "de/bu4", "de/bu3"]


def registered(own):
    spans = []
    for root in ("research/byte-windows.json", "research/data-windows.json"):
        index = json.loads((ROOT / root).read_bytes())
        for path in [root, *index.get("shards", [])]:
            if path in own:
                continue
            shard = json.loads((ROOT / path).read_bytes())
            for key in ("windows", "data_windows"):
                for x in shard.get(key) or []:
                    if x.get("target") != "node115":
                        continue
                    s = x.get("start", x.get("address"))
                    spans.append((s, x["end"] if "end" in x else s + x["size"]))
    return sorted(spans)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = SER + DE
    tables.SOURCE = (HERE / "linked.bin").relative_to(ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
    results = tables.compare(args.out, True)
    own = {p for p in json.loads((ROOT / "research/data-windows.json").read_bytes()).get("shards", [])
           if p.endswith("-" + FAMILY + ".json")}
    spans = registered(own)
    starts = [s for s, _ in spans]
    def taken(a, n):
        i = bisect.bisect_right(starts, a + n - 1)
        return any(s < a + n and a < e for s, e in spans[max(0, i - 64):i])
    skipped = sorted(a for a, (_, body) in results.items() if taken(a, len(body)))
    print("already registered by other evidence, left out:", len(skipped), [hex(a) for a in skipped][:20])
    results = {a: v for a, v in results.items() if a not in skipped}
    tables.BUILDS = [k for k in SER + DE if any(r["build"] == k for r, _ in results.values())]
    print("builds that place a section:", tables.BUILDS)
    tables.register(results, args.register, family=FAMILY)
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
