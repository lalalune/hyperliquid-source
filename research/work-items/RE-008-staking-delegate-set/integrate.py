"""One TokenDelegate object with both cleanup paths, the set and the clock."""
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
JOIN = Path("research/work-items/RE-008-staking-delegate-joined")
policy = runpy.run_path(str(HERE/"verify.py"))
joined = runpy.run_path(str(JOIN/"verify.py"))
# Exposing Address and adding the upstream slice reference changes these
# Rust suffixes. Keep checking the full label and the bound child section.
policy["ledger_suffix"] = {
    0x152: "943e4e31cad720d2", 0x2d1: "7aa80d89bb7f8cfb", 0x3a3: "110dbbbf79ec19db",
    0x3ff: "8c22e44f59099806", 0x479: "3250608cb3dd7362", 0x5b8: "c1451bd32874aa21",
    0x671: "18df832eedc0fecd", 0x686: "d2343c0c73110db3", 0x7d2: "943e4e31cad720d2",
    0x821: "c1451bd32874aa21", 0x876: "ac993e84fe738a87", 0x886: "64e691afd3849925",
    0x8de: "7aa80d89bb7f8cfb", 0x9b9: "7f3f4efe3c168de7"}
sha = policy["sha"]


def measure(t, frames, folder, obj):
    data, body = joined["measure"](t, frames, folder, obj, set_probe=policy)
    assert body == (JOIN/"bodies.bin").read_bytes()
    expected = json.loads((HERE/"records.json").read_bytes())
    set_rows = data["selector"]["rows"]
    for row, ref in zip(set_rows, expected["rows"], strict=True):
        assert row["compiler"] == ref["compiler"] and row["start"] == ref["start"]
        assert row["placed"] and row["extra_nops"] == 0
    spans = {}
    for row in data["rows"] + data["deadline"]["rows"] + set_rows:
        addr = int(row["start"], 16)
        item = (int(row["end"], 16), row["compiler"], row["raw"], len(row["fields"]))
        assert spans.setdefault(addr, item) == item
    keys = sorted(spans)
    assert all(spans[x][0] <= y for x, y in zip(keys, keys[1:]))
    assert len(spans) == 33 and sum(spans[a][0]-a for a in keys) == 17133
    assert sum(n for _, _, _, n in spans.values()) == 266
    return spans, data


def redirects(t, frames, folder):
    path = folder/"policy/total.o"
    raw = path.read_bytes()
    with path.open("rb") as stream:
        rel = ELFFile(stream).get_section_by_name(".rela.text.token_delegate")
        assert rel["sh_entsize"] == 24
        at = rel["sh_offset"]
    refs = {}
    for i in (1, 2, 3, 6):
        off = at+24*i
        field, kind = struct.unpack_from("<QI", raw, off)
        assert kind == 9
        refs[field] = off+12
    assert sorted(refs) == [302, 459, 503, 658]
    rejected = 0
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        path = Path(tmp)/"bad.o"
        for x in refs.values():
            for y in refs.values():
                if x == y:
                    continue
                assert raw[x:x+4] != raw[y:y+4]
                path.write_bytes(raw[:x]+raw[y:y+4]+raw[x+4:])
                try:
                    measure(t, frames, folder, path)
                except AssertionError:
                    rejected += 1
                    continue
                raise AssertionError((x, y))
    assert rejected == 12
    return rejected


if __name__ == "__main__":
    a, b = map(Path, sys.argv[1:])
    assert a.resolve() != b.resolve()
    x, y = a/"policy/total.o", b/"policy/total.o"
    assert x.read_bytes() == y.read_bytes()
    t = policy["state"].Target()
    policy["check_imports"]()
    joined["link"]["imports"](t)
    image = policy["image"]
    frames = policy["u"].Frames(image.read_target(image.NODE.read_bytes()))
    spans, data = measure(t, frames, a, x)
    assert (spans, data) == measure(t, frames, b, y)
    print(policy["SHA"], "two builds", sha(x.read_bytes()))
    print("comparison", sha(json.dumps(data, sort_keys=True).encode()))
    for addr, (end, digest, raw, fields) in sorted(spans.items()):
        print(hex(addr), hex(end), raw, fields, digest)
    print("33 FDEs, 17133 placed, 266 fields, raw", sum(r[2] for r in spans.values()))
    print("redirects rejected", redirects(t, frames, a))
