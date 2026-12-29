"""RE-001 #3906 / RE-002 #11364. Four insertions and their #115 callers."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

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
import runpy
import struct

HERE = Path(__file__).resolve().parent
prev = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-entries")/"replay.py"))
uc, shared, lib, require, instructions = (prev[k] for k in ("uc", "shared", "lib", "require", "instructions"))
STRING, PRECOMPILE, TEMPLATE, STATUS = 0x2DBFF30, 0x3CDA570, 0x3CE1B50, 0x4DD8960
SIZES = {STRING: 1954, PRECOMPILE: 2075, TEMPLATE: 2175, STATUS: 1361}
CRATES = {STRING: "address_string", PRECOMPILE: "precompile", TEMPLATE: "template", STATUS: "flag36"}
# Long wrapper, short wrapper and the helper called at long + 0x5e8.
PAIRS = [
    (0x553A870, 0x554EA60, 2141, 22, {0x5E9: (0x5551920, 0x5551540)}),
    (0x58C1690, 0x58C1540, 334, 3, {}),
    (0x5551920, 0x5551540, 980, 2, {0xD2: (0x926B54, 0x926B40)}),
]


def extract(root, profile, a):
    crate = "row_"+CRATES[a]
    hits = []
    for path in sorted((root/profile/"release/deps").glob(f"node115_l1map_insert_rows-*.{crate}-*.rcgu.o")):
        obj = uc.Object(path.read_bytes())
        for names, sec, off, n in obj.functions():
            for name in names:
                if n == SIZES[a] and crate in name and "6insert17" in name:
                    hits.append((obj, sec, off, n, lib["label"](name), sorted(map(lib["label"], names))))
    require(len(hits) == 1, "insert definition "+crate)
    row = lib["record"](a, profile, hits)
    row["packet"] = HERE.name
    return row


def rebuild(root):
    return dict(target_sha256=uc.SHA256, rows=[extract(root, "selected", a) for a in SIZES],
                controls=[extract(root, "original", a) for a in SIZES])


def compare_pair(image, a, b, n, count, expected):
    # Re-encode every PC-relative operand at b. Change only state offsets
    # with the measured +0xb70 difference and the specified base registers.
    md = lib["decoder"]()
    require(image.frame(a)["range"] == n and not uc.differences(image.frame(a), image.frame(b)), "pair frames")
    src, dst = image.body(a, n), image.body(b, n)
    left = lib["references"](md, src, a)
    right = lib["references"](md, dst, b)
    require(left.keys() == right.keys() and
            {p: (v, right[p]) for p, v in left.items() if v != right[p]} == expected, "pair destinations")
    data = bytearray(src)
    for p, v in right.items():
        struct.pack_into("<i", data, p, v-b-p-4)
    shifts = []
    for ins, other in zip(md.disasm(src, a), md.disasm(dst, b), strict=True):
        off = ins.address-a
        require(other.address-b == off and ins.size == other.size, "pair instruction extent")
        if data[off:off+ins.size] == other.bytes:
            continue
        if a == 0x5551920 and off == 0x2B7:
            require(ins.mnemonic == "add" and ins.op_str == "rdi, 0x14d8", "helper immediate")
            size, pos = ins.imm_size, ins.imm_offset
        else:
            require(ins.mnemonic in ("lea", "mov", "cmp", "add") and
                    any("["+reg+" + " in ins.op_str for reg in ("rsi", "r15", "rax", "rcx")), "state base")
            size, pos = ins.disp_size, ins.disp_offset
        require(size == 4 and off+pos not in left, "state field")
        original, = struct.unpack_from("<i", src, off+pos)
        struct.pack_into("<i", data, off+pos, original-0xB70)
        shifts.append([hex(off), hex(original), hex(original-0xB70)])
    require(len(shifts) == count and data == dst, "state layout")
    return dict(left=hex(a), right=hex(b), size=n, references=len(left), shifts=shifts)


def dispatch(image, a, table):
    body = image.body(a, 980)
    require(lib["references"](lib["decoder"](), body, a)[0xD2] == table, "jump table address")
    ins = instructions(image, a)
    for p, op, arg in [(0xC9, "mov", "r15d, 1"), (0x12F, "cmp", "rcx, 7"), (0x13C, "sub", "rsi, 2"),
                       (0x140, "cmovb", "rsi, r15"), (0x14C, "movsxd", "rax, dword ptr [r13 + rsi*4]"),
                       (0x151, "add", "rax, r13"), (0x154, "jmp", "rax")]:
        require(ins[a+p] == (op, arg), "dispatch instruction")
    pos = image._offset(".rodata", table)
    targets = [table+d-a for d in struct.unpack_from("<5i", image.data, pos)]
    require(targets == [0x17B, 0x156, 0xF0, 0x203, 0x16E] and all(a+t in ins for t in targets), "switch entries")
    return [hex(t) for t in targets]


def callers(image):
    report = [compare_pair(image, *args) for args in PAIRS]
    for a, b, _, _, _ in PAIRS[:2]:
        off, field = (0x7FA, 0x79B) if a == 0x553A870 else (0x11F, 0xD2)
        for parent, slot in ((a, 0x44F8), (b, 0x3988)):
            ins = instructions(image, parent)
            require(ins[parent+field] == ("lea", f"rsi, [rcx + {slot:#x}]") and
                    ins[parent+off] == ("call", hex(STATUS)), "status map")
    for a, table in zip(PAIRS[2][:2], PAIRS[2][4][0xD2], strict=True):
        report[2][hex(table)] = dispatch(image, a, table)
    for parent, pc, callee, test, tag in [
        (0x2C76380, 0x2C76685, STRING, 13, "rsi, rbx"),
        (0x3BCA9B0, 0x3BCAC10, PRECOMPILE, 13, "rax, 4"),
        (0x3EE7120, 0x3EE74DF, PRECOMPILE, 10, "rax, 4"),
        (0x448D7B0, 0x448DC57, TEMPLATE, 15, "qword ptr [rsp + 0x70], rax"),
        (0x448EC10, 0x448ED19, TEMPLATE, 5, "qword ptr [rsp + 0x98], r13"),
    ]:
        ins = instructions(image, parent)
        require(ins[pc] == ("call", hex(callee)) and ins[pc+test] == ("cmp", tag), "old value test")
    for parent, off in [(0x448D7B0, 0x4C4), (0x448EC10, 0x120), (TEMPLATE, 0x86C), (TEMPLATE, 0x857)]:
        dest = 0x44E3B70 if parent != TEMPLATE else (0x3F41380 if off == 0x86C else 0x3D10F50)
        require(instructions(image, parent)[parent+off] == ("call", hex(dest)), "template drop")
    report.append(compare_pair(image, 0x3F41380, 0x44E3B70, 628, 0, {}))
    require(image.frame(0x3D10F50)["range"] == 628 and not uc.differences(
        image.frame(0x3D10F50), image.frame(0x44E3B70)) and
        image.body(0x3D10F50, 628)[0x35] != image.body(0x44E3B70, 628)[0x35], "distinct cleanup")
    return report


def place(row, image, ref):
    a = row["start"]
    require(row["packet"] == HERE.name and "row_"+CRATES[a] in row["symbol"] and
            "6insert17" in row["symbol"] and row["symbol"] in row["aliases"], "crate or method")
    data = bytearray.fromhex(row["body"])
    require(sha256(data).hexdigest() == ref["source_body_sha256"], "compiler bytes")
    target = image.body(a, SIZES[a])
    fields = lib["references"](lib["decoder"](), target, a)
    require(list(fields) == [p for p, _ in row["relocations"]], "operand list")
    for (p, kind), add, name, f in zip(row["relocations"], row["addends"], row["names"], ref["fields"], strict=True):
        dest = fields[p]
        require((p, kind, add, hex(dest)) == (f["offset"], f["kind"], f["addend"], f["destination"])
                and add == -4, "field placement")
        if kind == 4:
            require(dest == 0x63F0A50 if name == "_Unwind_Resume" else dest in image.fdes, "call target")
        elif kind == 9:
            require(image.slots.get(dest) == f["got_target"] if f.get("got_target") else
                    dest == 0x64DFB50 and "memcmp" in name, "GOT binding")
        else:
            require(kind == 2 and "anon." in name and f["section"] in (".rodata", ".data.rel.ro"), "panic data")
            image._offset(f["section"], dest)
        struct.pack_into("<i", data, p, dest+add-a-p)
    require(data == target and sha256(data).hexdigest() == ref["target_body_sha256"], "linked code")


def compare(doc, image):
    prior = json.loads(prev["PRIOR"].read_bytes())
    require(doc["target_sha256"] == prior["target"]["sha256"] == uc.SHA256, "target digest")
    refs = {r["start"]: r for r in prior["records"] if r["start"] in SIZES}
    ledger = shared["check"](doc["rows"], image, SIZES)
    prev["imports"](image)
    for row, control in zip(doc["rows"], doc["controls"], strict=True):
        a = row["start"]
        require(control["start"] == a and (row["model"], control["model"]) == ("selected", "original"), "profiles")
        for candidate in (row, control):
            place(candidate, image, refs[a])
        frame = shared["decode"](control["frame"])
        require(control["record"] == shared["ledger"].frame_digest(frame) and
                control["fde_bytes"] == row["fde_bytes"]+4 and
                control["frame"] == {**row["frame"], "cfa": row["frame"]["cfa"]+"00000000"} and
                uc.differences(frame, image.frame(a)) == ["cfa"], "control padding")
    return ledger, callers(image)


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing requires both builds")
    path = HERE/"records.json"
    doc = rebuild(args.objects) if args.objects else json.loads(path.read_bytes())
    ledger, report = compare(doc, uc.load_target())
    for file, data in [(path, json.dumps(doc, indent=2)+"\n"), (HERE/"results.tsv", ledger),
                       (HERE/"pairs.json", json.dumps(report, indent=2)+"\n")]:
        if args.write:
            file.write_bytes(data.encode())
        require(file.read_bytes() == data.encode(), file.name)
    print("Linux x86-64 node #115", uc.SHA256)
    print("Fresh builds" if args.objects else "Saved records")
    for r in doc["rows"]:
        a = r["start"]
        print(hex(a), CRATES[a], SIZES[a], "bytes, unwind equal, original CFA +4")
    print(sum(SIZES.values()), "bytes,", sum(len(r["relocations"]) for r in doc["rows"]), "operands")
    for pair in report:
        print(pair["left"], pair["right"], len(pair["shifts"]), "state offsets,", pair["references"], "references")


if __name__ == "__main__":
    main()
