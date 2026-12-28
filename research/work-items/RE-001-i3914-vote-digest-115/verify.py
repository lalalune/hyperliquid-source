"""RE-001 #3914. Static check of the exchange-vote digest insertion and all six direct helpers."""
import argparse
import json
from pathlib import Path
from hashlib import sha256
import runpy
import struct

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

BUILD = runpy.run_path(str(HERE / "build.py"))
T = BUILD["T"]
V, C, uc, require = T["V"], T["CLEAN"], T["uc"], T["require"]
INSERT, NEXT = T["DIGEST"], 0x244BE40
RESUME = 0x63F0A50
ALLOC, FREE, CLEANUP = 0x64DF480, 0x64DF4A0, 0x64DF4C0
ERROR, CMP, UNWRAP = 0x64DF490, 0x64DFB50, 0x64DF830
# Ordered by the compiler's displacement fields. Slot addresses are kept
# separate from their contents so an indirect call cannot become a direct one.
EDGES = {
    INSERT: (*T["CHILDREN"][:4], CMP, *T["CHILDREN"][4:], 0x5EE15F, 0x642FAF0, 0x64DF770, RESUME),
    0x234A110: (0x64DF498, ALLOC, NEXT, NEXT, 0x231E050, NEXT, CLEANUP, NEXT,
                FREE, RESUME, CLEANUP, NEXT, RESUME, CLEANUP),
    NEXT: (FREE, FREE, FREE, FREE, 0x642FBA8, UNWRAP, 0x642FC20, UNWRAP),
    0x24C58A0: (CMP,) * 5,
    0x23B5550: (0x2374D40, ALLOC, 0x1D0D380, FREE, 0x26D08B0, ERROR, 0x64E5860, FREE, RESUME),
    0x26D7CF0: (0x1C70D30, ALLOC, ERROR, 0x4585C0, 0x641FAB8, 0x64DF730),
    0x24C06D0: (0x64E5F38, 0x24DCE70, 0x24DCE70, 0x5EF172, 0x6431578, 0x64DF6B8),
}
SLOTS = {
    ALLOC: ("9je_malloc", 0x6355830), FREE: ("11je_sdallocx", 0x635DE30),
    ERROR: ("18handle_alloc_error", 0x141E251), CLEANUP: ("16panic_in_cleanup", 0x1680CAB),
    UNWRAP: ("13unwrap_failed", 0x1680C10), 0x64DF770: ("13expect_failed", 0x1680BD0),
    0x64DF498: ("12handle_error", 0x141E264), 0x64DF730: ("5panic", 0x1680E60),
    0x64DF6B8: ("9panic_fmt", 0x1680E80), 0x64E5860: ("14driftsort_main", 0x3700AF0),
    0x64E5F38: ("4grow", 0x455E1A0),
}
DIRECT = {
    0x231E050: "21do_reserve_and_handle", 0x2374D40: "12SpecFromIter",
    0x1D0D380: "9bulk_push", 0x26D08B0: "25insertion_sort_shift_left",
    0x1C70D30: "16insert_recursing", 0x24DCE70: "9wrap_copy",
}
TEXT = {0x5EE15F: b"Out of bounds access", 0x5EF172: b"index out of bounds",
        0x4585C0: b"assertion failed: idx < CAPACITY"}


def operand(image, dst, kind, label, data, names):
    if dst in SLOTS:
        role, address = SLOTS[dst]
        require(kind == 9 and role in label and image.slots[dst] == hex(address), "slot binding")
    elif dst == CMP:
        require(kind == 9 and label == "memcmp", "memcmp import")
    elif dst == RESUME:
        require(kind == 4 and label == "_Unwind_Resume", "resume")
    elif dst in DIRECT:
        require(kind == 4 and dst in image.fdes and DIRECT[dst] in label, "nested role")
    elif dst in EDGES:
        require(kind == 4 and T["signature"](label.removeprefix(".text.")) == names[dst], "callee")
    elif dst in TEXT:
        value = TEXT[dst]
        at = image._offset(".rodata", dst)
        require(kind == 2 and image.data[at:at+len(value)] == value == bytes.fromhex(data[label]), "message")
    else:
        require(kind == 2 and dst in C["location_copies"](image, data[label]), "Location")


def check(image, addr, row, names):
    require(T["signature"](row["name"]) == names[addr], "symbol")
    raw, fields = bytes.fromhex(row["body"]), row["fields"]
    size = image.fdes[addr]["end"] - addr
    require(len(raw) == size, "extent")
    native = image.body(addr, size)
    mask = V["fields"](raw, fields)
    require(all(x == y or i in mask for i, (x, y) in enumerate(zip(raw, native))), "fixed byte")
    require(T["pack"](image.frame(addr)) == row["unwind"], "frame")
    require({f[3] for f in fields if f[1] == 2} == set(row["data"]), "data inventory")
    ends = {i.address + i.size: i for i in C["decode"](raw).values()}
    for (off, kind, _, label), dst in zip(fields, EDGES[addr], strict=True):
        ins = ends.get(off+4)
        require(ins and ((kind == 4 and ins.size == 5 and ins.bytes[0] == 0xe8) or
                         (kind in (2, 9) and ins.address + ins.disp_offset == off
                          and ins.disp_size == 4 and "[rip]" in ins.op_str)), "field encoding")
        require(addr + off + 4 + struct.unpack_from("<i", native, off)[0] == dst, "destination")
        operand(image, dst, kind, label, row["data"], names)
    equal = sum(x == y for x, y in zip(raw, native))
    sites = len(row["unwind"]["sites"] or [])
    print(hex(addr), size, "bytes", equal, "raw equal", size-len(mask), "fixed", len(fields),
          "fields", sites, "sites")
    return size, equal, size-len(mask), len(fields), sites


def controls(doc, names):
    old = doc["control"]
    require(set(old) == {"0x244be40", "0x23b5550", "0x24c06d0"}, "controls")
    for key, row in old.items():
        require(T["signature"](row["name"]) == names[int(key, 16)], "control symbol")
        V["fields"](bytes.fromhex(row["body"]), row["fields"])
    for addr, off, role in ((0x23B5550, 349, "14driftsort_main"), (0x24C06D0, 42, "4grow")):
        for group, delta, kind in (("control", 0, 4), ("tracker", 1, 9)):
            row = doc[group][hex(addr)]
            raw = bytes.fromhex(row["body"])
            require(len(raw) == (402 if addr == 0x23B5550 else 253) + delta, "control extent")
            p = off+delta
            require(raw[off-1:p] == (b"\xe8" if not delta else b"\xff\x15") and
                    any(f[:3] == [p, kind, -4] and role in f[3] for f in row["fields"]), "call form")
        print(hex(addr), role, "direct control", off-1, "-> indirect")
    for group in ("control", "tracker"):
        row = doc[group][hex(NEXT)]
        require(T["signature"](row["name"]) == names[NEXT] and
                len(bytes.fromhex(row["body"])) == 958 and
                row["unwind"]["range"] == 958, "iterator control")
    print(hex(NEXT), "control and tracker 958 bytes, iterator build 938 bytes")


def verify(image, doc):
    print("node #115", uc.SHA256)
    V["imports"](image)
    names = {v: k for k, v in BUILD["names"]().items()}
    require(names[INSERT] == T["signature"](T["primary"](image)[INSERT]), "tracker edge")
    require(set(doc["tracker"]) == set(map(hex, EDGES)) and
            set(doc["iterator"]) == {hex(NEXT)}, "function inventory")
    controls(doc, names)
    totals = [check(image, addr, (doc["iterator"] if addr == NEXT else doc["tracker"])[hex(addr)], names)
              for addr in EDGES]
    print("across builds: extent, raw equal, fixed, fields, sites", *map(sum, zip(*totals)))


if __name__ == "__main__":
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    doc = json.loads((HERE / "records.json").read_bytes())
    if args.rebuild:
        require(BUILD["build"]() == doc, "fresh objects")
    verify(uc.load_target(), doc)
