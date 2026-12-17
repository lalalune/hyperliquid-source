"""RE-009 lower root descriptor table and singleton slice construction."""
import csv
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2B7F5B0, 0x2B807EC
GUARD, LAUNCH = 0x2B7FC0B - START, 0x2B8076A - START


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(code):
    # The descriptor prefix and the later slice construction have no branches.
    # Track REX.R and the two displacement widths separately.
    check(code[:7].hex() == "4881ec680b0000", "stack extent")
    regs, stores = {7: ("group", 0)}, {}
    pos = 7
    while pos < LAUNCH:
        if pos == GUARD:
            check(code[pos:pos+30].hex() ==
                  "b00131c9483b0e0f80cc0b0000b00348837e103b0f85bf0b0000488b4608",
                  "root and count checks")
            regs = {0: ("destination", 8)}
            pos += 30
            continue
        if code[pos:pos+5].hex() == "c644240600":
            stores[6] = ("stop", 0)
            pos += 5
            continue
        rex, op, m = code[pos:pos+3]
        check(rex in (0x48, 0x4c), "rex")
        reg = ((rex & 4) << 1) | ((m >> 3) & 7)
        mod, base = m >> 6, m & 7
        pos += 3
        if mod == 0 and base == 5 and op == 0x8d:
            regs[reg] = ("table", START + pos + 4 + struct.unpack_from("<i", code, pos)[0])
            pos += 4
            continue
        check(mod in (1, 2), "address form")
        if base == 4:
            check(code[pos] == 0x24, "stack base")
            pos += 1
        disp = struct.unpack_from("<b" if mod == 1 else "<i", code, pos)[0]
        pos += 1 if mod == 1 else 4
        if op == 0x8b and base == 7:
            regs[reg] = ("capture", disp)
        elif op == 0x8d and base == 4:
            regs[reg] = ("stack", disp)
        elif base == 4 and op in (0x89, 0xc7):
            check(disp not in stores, "duplicate store")
            if op == 0xc7:
                check(reg == 0, "immediate form")
                stores[disp] = ("count", struct.unpack_from("<i", code, pos)[0])
                pos += 4
            else:
                stores[disp] = regs[reg]
        else:
            raise ValueError(f"unexpected operation at {START + pos:#x}")
    check(pos == LAUNCH and stores[6] == ("stop", 0), "launch")
    for off in (0x3b8, 0x7a8):
        check(stores[off] == ("destination", 8) and stores[off+8] == ("count", 59), "output")
    check(stores[0x3c8] == ("stack", 0x3f8) and stores[0x3d0] == ("count", 59), "input")
    tables = []
    for slot in range(59):
        at = 8 + 16 * slot
        expected = ("capture", 8 * (slot + 15)) if slot else ("group", 0)
        check(stores[at] == expected and stores[at+8][0] == "table", "descriptor")
        tables.append(stores[at+8][1])
        for off in (0x3f8 + 16 * slot, 0x7b8 + 16 * slot):
            check(stores[off] == ("stack", at) and stores[off+8] == ("count", 1), "singleton")
    check(len(stores) == 59 * 6 + 7, "unexpected stores")
    return tables


def read_image():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(image) == SHA, "digest")
    secs = {s["name"]: s for s in sections(image)}
    frames = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    check(frames[START] == END, "extent")

    def read(section, va, length):
        s = secs[section]
        delta = va - s["address"]
        check(0 <= delta <= s["size"] - length, section)
        pos = s["offset"] + delta
        return image[pos:pos+length]

    rela = secs[".rela.dyn"]
    slots = {a: dest for a, kind, dest in struct.iter_unpack(
        "<QQq", read(".rela.dyn", rela["address"], rela["size"])) if kind == 8}
    return read, frames, slots


def collect(read, frames, slots):
    code = read(".text", START, END - START)
    tables = decode(code)
    check(read(".text", 0x269A7E7, 13).hex() == "488dbc2428010000488d742418", "caller input")
    calls = []
    for site, op, dest in [(0x269A7F4, b"\xe8", START), (0x2B8076C, b"\xe8", 0x5BBD780),
                           (0x2B80781, b"\xff\x15", 0x5BBC210), (0x2B807DF, b"\xe8", 0x29F9300),
                           (0x29F93C9, b"\xe8", 0x26E1660)]:
        raw = read(".text", site, len(op) + 4)
        addr = site + len(raw) + struct.unpack_from("<i", raw, len(op))[0]
        check(raw.startswith(op) and (slots[addr] if len(op) == 2 else addr) == dest, "call")
        calls.append(dict(site=site, address=addr, destination=dest))
    source = HERE.parent / "RE-009-abci-freeze-snapshot-115/captures.tsv"
    with source.open() as f:
        pointers = list(csv.DictReader(f, delimiter="\t"))
    check(len(pointers) == 74, "pointer count")
    for i, pointer in enumerate(pointers):
        state = int(pointer["state_offset"], 16)
        load = b"\x49\x8d\x87" + struct.pack("<I", state) if i else b""
        store = (b"\x48" if i else b"\x4c") + (b"\x89\x84\x24" if i else b"\x89\xbc\x24")
        expected = load + store + struct.pack("<I", 0x128 + 8*i)
        check(read(".text", int(pointer["instruction_va"], 16), len(load)) +
              read(".text", int(pointer["store_va"], 16), 8) == expected,
              "capture")
    rows = []
    for i, addr in enumerate(tables):
        raw = read(".data.rel.ro", addr, 40)
        drop, size, align, visit, create = struct.unpack("<5Q", raw)
        check(drop == visit == create == 0 and align and align & (align-1) == 0, "table")
        check(addr + 8 not in slots and addr + 16 not in slots, "literal layout")
        targets = [slots.get(addr, 0), slots[addr+24], slots[addr+32]]
        check(all(a in frames for a in targets[1:]) and
              (not targets[0] or targets[0] in frames), "method FDE")
        captures = [i + 15] if i else list(range(16))
        rows.append(dict(slot=i, captures=captures, state_offsets=[
            int(pointers[j]["state_offset"], 16) for j in captures], table=addr,
            size=size, alignment=align, drop=targets[0], visitor=targets[1], constructor=targets[2]))
    return dict(target_sha256=SHA, start=START, end=END, body_sha256=sha(code), calls=calls, rows=rows)
