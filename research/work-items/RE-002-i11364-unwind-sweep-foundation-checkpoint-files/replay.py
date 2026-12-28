"""RE-001 #3906 / RE-002 #11364. Node #115 file paths and boxed state readers."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct


MANIFEST_EXTERNAL = frozenset(set())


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
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
prev = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-entries")/"replay.py"))
lib, uc, shared, require, instructions = (prev[k] for k in ("lib", "uc", "shared", "require", "instructions"))
REMOVE, PREDICATE, NODE, ABCI = 0x1502770, 0x150BD10, 0x26A3610, 0x422E410
SIZES = {REMOVE: 85, PREDICATE: 186, NODE: 796, ABCI: 796}
PROBES = {
    REMOVE: ("removal", "rd16/objects/*.o", "remove_dir_if_dir"),
    PREDICATE: ("listing", "listing/faprobe.*.rcgu.o", "7is_file"),
    NODE: ("reader", "reader/release/deps/app-*.rcgu.o", "2fu14read_from_file17h"),
}
DECODERS = {
    NODE: (0x1D74270, 0x1F3D760, 2115, 0x1B44F30),
    ABCI: (0x3EF18B0, 0x404C260, 2242, 0x3266520),
}


def rebuild(root):
    rows = []
    for a, (model, glob, marker) in PROBES.items():
        hits = []
        for path in sorted(root.glob(glob)):
            data = path.read_bytes()
            if data[:4] != b"\x7fELF" or marker.encode() not in data:
                continue
            obj = uc.Object(data)
            for names, sec, off, n in obj.functions():
                for name in names:
                    if marker in name and n == SIZES[a]:
                        hits.append((obj, sec, off, n, name, list(names)))
        require(len(hits) == 1, "unique object "+model)
        rows.append({**lib["record"](a, model, hits), "packet": HERE.name})
    rows.append({**rows[-1], "start": ABCI})
    return dict(target_sha256=uc.SHA256, rows=rows)


# Four fields were already resolved in the historical witnesses. The
# unlinked compiler objects carry relocations for all four.
EXTRA = {
    (PREDICATE, 155): (9, 0x64DF9F0, 0x5C87D50),
    (PREDICATE, 176): (4, 0x63F0A50, None),
    (PREDICATE, 182): (9, 0x64DF4C0, 0x1680CAB),
    (ABCI, 792): (4, 0x63F0A50, None),
}


def place(image, row, prior):
    a = row["start"]
    model, _, marker = PROBES[NODE if a == ABCI else a]
    require(row["model"] == model and row["packet"] == HERE.name and
            marker in row["symbol"] and row["symbol"] in row["aliases"], "source model")
    data = bytearray.fromhex(row["body"])
    target = image.body(a, SIZES[a])
    fields = lib["references"](lib["decoder"](), target, a)
    require(list(fields) == [p for p, _ in row["relocations"]], "operand positions")
    expected = {f["offset"]: (f["kind"], f["addend"], int(f["destination"], 16), f.get("got_target"))
                for f in prior["fields"]}
    witness = data.copy()
    for (start, p), (k, dest, slot) in EXTRA.items():
        if start != a:
            continue
        require(p not in expected, "duplicate binding")
        expected[p] = k, -4, dest, hex(slot) if slot else None
        struct.pack_into("<i", witness, p, dest-a-p-4)
    require(set(expected) == set(fields) and sha256(witness).hexdigest() == prior["source_body_sha256"],
            "historical witness")
    for (p, k), add, sym in zip(row["relocations"], row["addends"], row["names"], strict=True):
        kind, offset, dest, slot = expected[p]
        require((k, add, fields[p]) == (kind, offset, dest+offset+4), "operand binding")
        if k == 9:
            require(slot and image.slots.get(dest) == slot, "slot target")
        elif k == 4:
            require(dest == 0x63F0A50 if sym == "_Unwind_Resume" else dest in image.fdes, "direct call")
        else:
            require(k == 2 and (add == -4 or (a == PREDICATE and "ARGUMENTS" in sym and add == 20)),
                    "data reference")
        struct.pack_into("<i", data, p, dest+add-a-p)
    require(data == target and sha256(data).hexdigest() == prior["target_body_sha256"], "placed body")
    return dict(bytes=len(data), sha256=sha256(data).hexdigest(), operands=[hex(v) for v in fields.values()])


def context(image):
    checks = {}

    def check(start, offset, op, arg):
        if start not in decoded:
            decoded[start] = instructions(image, start)
        pc = start+offset
        require(decoded[start].get(pc) == (op, arg), f"branch {pc:#x}")
        checks[hex(pc)] = [hex(start), op, arg]

    decoded = {}
    pos = image._offset(".rodata", 0x458FC8)
    require(image.data[pos:pos+8] == b"exchange", "exchange literal")
    key = hex(int.from_bytes(b"exchange", "little"))
    for a, (wrapper, visitor, size, rmp) in DECODERS.items():
        require([image.frame(v)["range"] for v in (wrapper, visitor, rmp)] == [368, size, 5239],
                "decoder lengths")
        check(a, 0x21E, "call", hex(wrapper))
        check(wrapper, 0x4A, "call", hex(visitor))
        check(visitor, 0x16D, "cmp", "qword ptr [rsp + 0x38], 8")
        check(visitor, 0x173, "jne", hex(visitor+0x184))
        check(visitor, 0x175, "movabs", "rax, "+key)
        check(visitor, 0x17F, "cmp", "qword ptr [r14], rax")
        check(visitor, 0x182, "je", hex(visitor+0x200))
        check(a, 0x29A, "call", hex(rmp))
        check(rmp, 0x594, "cmp", "qword ptr [rsp + 0x2860], 8")
        check(rmp, 0x59D, "jne", hex(rmp+0x2A7))
        check(rmp, 0x5AB, "movabs", "rcx, "+key)
        check(rmp, 0x5B5, "cmp", "qword ptr [rax], rcx")
        check(rmp, 0x5B8, "jne", hex(rmp+0x2A7))
        check(a, 0x29F, "cmp", "byte ptr [rsp + 0x68], 9")
        check(a, 0x2A4, "jne", hex(a+0x2B8))
        check(a, 0x2A6, "mov", "rbx, qword ptr [rsp + 0x70]")

    for parent, pc, dest, reg, op, branch in (
        (0x2ADCE40, 0x2ADCEEF, NODE, "r14", "je", 0x2ADD0E5),
        (0x2CC1120, 0x2CC1249, NODE, "r15", "je", 0x2CC15BA),
        (0x2AE41E0, 0x2AE4F0B, ABCI, "r15", "jne", 0x2AE5F3C),
        (0x2CDE430, 0x2CDF007, ABCI, "r14", "jne", 0x2CDFFF8),
    ):
        off = pc-parent
        check(parent, off, "call", hex(dest))
        check(parent, off+5, "mov", reg+", rdx")
        check(parent, off+8, "test", "al, 1")
        check(parent, off+10, op, hex(branch))
    check(0x3C13520, 0x16, "call", hex(ABCI))
    check(0x3C13520, 0x1B, "cmp", "rax, 1")
    check(0x3C13520, 0x1F, "jne", "0x3c13587")
    check(0x564A680, 0xC, "call", hex(ABCI))
    check(0x564A680, 0x11, "test", "al, 1")
    check(0x564A680, 0x13, "jne", "0x564a69e")
    check(0x564A680, 0x15, "mov", "rax, rdx")
    for pc, op, branch in ((0x153FEE6, "jne", 0x153FF64), (0x1540313, "je", 0x1540070)):
        off = pc-0x153FE90
        check(0x153FE90, off, "call", hex(PREDICATE))
        check(0x153FE90, off+5, "test", "al, al")
        check(0x153FE90, off+7, op, hex(branch))
    check(0x5A64AA0, 0x1681, "call", "qword ptr [rip + 0xa7a8e1]")
    require(image.slots[0x5A66121+6+0xA7A8E1] == hex(REMOVE), "removal slot")
    check(REMOVE, 0x15, "je", "0x15027bd")
    check(REMOVE, 0x34, "call", "0x1561530")
    check(REMOVE, 0x3C, "je", "0x15027bd")
    check(REMOVE, 0x4B, "jmp", "qword ptr [rcx]")
    return checks


def compare(doc, image):
    prior = json.loads(prev["PRIOR"].read_bytes())
    require(doc["target_sha256"] == prior["target"]["sha256"] == uc.SHA256, "target digest")
    refs = {r["start"]: r for r in prior["records"] if r["start"] in SIZES}
    rows = doc["rows"]
    require([r["start"] for r in rows] == list(SIZES) and rows[-1] == {**rows[-2], "start": ABCI},
            "same reader object")
    ledger = shared["check"](rows, image, SIZES)
    placed = {hex(r["start"]): place(image, r, refs[r["start"]]) for r in rows}
    return ledger, dict(target_sha256=uc.SHA256, placed=placed, instructions=context(image))


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.objects:
        parser.error("--write needs --objects")
    path = HERE/"records.json"
    doc = rebuild(args.objects) if args.objects else json.loads(path.read_bytes())
    ledger, observed = compare(doc, uc.load_target())
    for file, data in [(path, json.dumps(doc, indent=2)+"\n"), (HERE/"results.tsv", ledger),
                       (HERE/"branches.json", json.dumps(observed, indent=2)+"\n")]:
        if args.write:
            file.write_text(data)
        else:
            require(file.read_text() == data, "replay differs "+file.name)
    print("node #115", uc.SHA256)
    print("matching bodies and unwind records", len(SIZES), "bytes", sum(SIZES.values()))
    print("placed fields", sum(len(r["relocations"]) for r in doc["rows"]),
          "checked instructions", len(observed["instructions"]))


if __name__ == "__main__":
    main()
