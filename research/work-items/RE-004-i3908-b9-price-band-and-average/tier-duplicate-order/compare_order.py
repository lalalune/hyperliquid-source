"""Follow both tier sort instantiations through their actual object symbols."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "large-tier-map"))
import check as c

idx = [c.definitions(i) for i in (1, 2)]
c.direct[0x3e08630] = "drift4sort"
for slot, dest in [(0x64e99c0, 0x42de850), (0x64e9d48, 0x429b020)]:
    assert c.dyn[slot][:2] == (8, dest)
    c.slots[slot] = (dest, "quicksort")
    print("RELATIVE", hex(slot), hex(dest))
line, = [s for s in c.table.splitlines() if s.startswith("00000000064df508 ")]
assert "GLOB_DAT" in line and "memcpy@GLIBC_2.14 + 0" in line
print(line)
c.slots[0x64df508] = (0x64df508, "memcpy")  # external, slot only
assert c.witness(0x3cc5bfe, "call") == 0x3d9a120
assert c.witness(0x3cc5cb1, "call") == 0x64e9120
rows = {0x3cc5bd0: next(n for n in idx[0] if "storage7convert17" in n)}
for va in (0x3cc5bd0, 0x387b360, 0x36eac80, 0x36fb630, 0x3e08630, 0x3e3c720):
    a, b = [c.read(index, rows[va]) for index in idx]
    assert a == b
    for dst, name in c.place(va, *a).items():
        if dst == 0x4370370 and va == 0x387b360:
            other = name
            assert other != rows[dst]
            continue
        assert rows.setdefault(dst, name) == name
for left, right in [(0x36eac80, 0x36fb630), (0x3e08630, 0x3e3c720), (0x42de850, 0x429b020)]:
    assert rows[left] != rows[right]
    print("distinct", rows[left], rows[right])
# These leaves have no RELA section. Require entire section equality.
for va, symbol in [(0x3d9a120, rows[0x3d9a120]), (0x4370370, rows[0x4370370])]:
    print("leaf symbol", symbol)
    for index in idx:
        obj, = index[symbol]
        data = obj.read_bytes()
        sections = c.elf.sections(data)
        key = ".text." + symbol
        assert not any(s["name"] == ".rela" + key for s in sections)
        sec, = [s for s in sections if s["name"] == key]
        if va == 0x4370370:
            records = c.subprocess.check_output(["readelf", "-Ws", obj], text=True).splitlines()
            for label in (symbol, other):
                rec, = [r.split() for r in records if r.endswith(" " + label)]
                print("alias", *rec)
                assert rec[1:7] == ["0000000000000000", "191", "FUNC", "GLOBAL", "HIDDEN", str(sections.index(sec))]
        off = sec["offset"]
        body = data[off:off+sec["size"]]
        print("leaf", hex(va), c.elf.sha(body))
        assert c.im.get(va, len(body)) == body
    c.place(va, body, [])
