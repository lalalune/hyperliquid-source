"""Follow actual l1 ThinLTO calls out of the tier conversion."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'large-tier-map'))
import check as c

builds = [c.definitions(n) for n in (1, 2)]
parents = Path("work/i3908/parents.log").read_text().splitlines()
for slot, version in [(0x64df508, "memcpy@GLIBC_2.14"), (0x64df568, "memmove@GLIBC_2.2.5")]:
    row, = [r for r in c.table.splitlines() if r.startswith(f"{slot:016x} ")]
    assert "GLOB_DAT" in row and version + " + 0" in row
    print(row)
    c.slots[slot] = (slot, version.split("@")[0])
for addr, dst, role in [(0x64df580, 0x635a790, "_rjem_rallocx"),
                        (0x64df588, 0x635a7a0, "_rjem_realloc"),
                        (0x64df590, 0x63577f0, "_rjem_mallocx")]:
    assert c.dyn[addr][:2] == (8, dst)
    c.slots[addr] = (dst, role)
    print("RELATIVE", hex(addr), hex(dst), role)
c.direct.update({0x43bd910: "do_reserve_and_handle", 0x43bd550: "finish_grow"})


def follow(site, va, offset):
    assert c.witness(site, "call") == va
    name, = [r.split()[4] for r in parents if r.startswith(f"RELA {offset} 4 -4 ")
             and r.endswith(f" {va:#x} {va:#x}")]
    return name


def compare(va, name):
    pair = []
    for index in builds:
        obj, = index.get(name, index.get("unlikely." + name, []))
        print("unit", c.elf.sha(obj.read_bytes()), name)
        pair.append(c.extract(obj, name, None))
    assert pair[0] == pair[1]
    return c.place(va, *pair[0])


if __name__ == "__main__":
    links = follow(0x387b376, 0x3d7be90, 23)
    for va, end in [(0x3d7be90, 0x43bd910), (0x43bd910, 0x43bd550), (0x43bd550, None)]:
        calls = compare(va, links)
        if end:
            links = calls[end]
    for row in parents:
        if row.startswith("0x") and (0x3cc5c03 <= int(row.split()[0], 16) <= 0x3cc5c39
                                     or 0x387b360 <= int(row.split()[0], 16) <= 0x387b376):
            print("caller", row)
