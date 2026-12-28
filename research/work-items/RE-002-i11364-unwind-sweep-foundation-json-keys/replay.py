"""RE-001 #3906 and RE-002 #11364. Nine #115 JSON map readers and their key and value edges."""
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
# size, caller, call, key accessor, value accessor, inner decoder, grow slot, row constructor
PLAN = {
    0x278B290: (462, 0x2D8DDD0, 0x2D8E019, 0x1DB9C90, 0x1DBA150, 0x1F89700, 0x64E6530, 0x2DAC950),
    0x27B5930: (462, 0x2D809B0, 0x2D80BF9, 0x1DB9C90, 0x1DBD750, 0x1EECC90, 0x64E6900, 0x2DA6060),
    0x27BDC40: (511, 0x2D72950, 0x2D72B85, 0x1DB9C90, 0x1DBE340, 0x1F018A0, 0x64E6950, 0x2DAB170),
    0x3724830: (462, 0x3C7CD80, 0x3C7CFB2, 0x3F47D40, 0x3F49880, 0x40C0970, 0x64E6900, 0x3CBF110),
    0x3741960: (462, 0x3C86010, 0x3C86242, 0x3F47D40, 0x3F4A940, 0x408BB50, 0x64E6530, 0x3CBBEF0),
    0x3743370: (810, 0x3C8F250, 0x3C8F482, 0x3F479F0, 0x3F48840, 0x403FD60, 0x64E6728, 0x3CC39C0),
    0x3758E60: (511, 0x3C88320, 0x3C88552, 0x3F47D40, 0x3F4A180, 0x4064170, 0x64E6950, 0x3CB1ED0),
    0x375A4F0: (718, 0x3CAF8E0, 0x3CAFB12, 0x3F479F0, 0x3F4B960, 0x3FD60A0, 0x64E6560, 0x3CB4390),
    0x3763F50: (810, 0x3C95CF0, 0x3C95F22, 0x3F479F0, 0x3F48940, 0x4018390, 0x64E65E0, 0x3CB2D50),
}
SIZES = {a: plan[0] for a, plan in PLAN.items()}
# Source marker, key offset, value offset, constructor offset and growth helper.
MODELS = {
    462: ("17AddCrossScaledVlm", 0x75, 0x91, 0x112, 0x43BBF00),
    511: ("15Aqav2DayHistory", 0x99, 0xB7, 0x141, 0x43BBC60),
    810: ("3ids4H160", 0xD3, 0x12D, 0x252, 0x43BC360),
    718: ("6string6String", 0x9F, 0xE5, 0x168, 0x43BC3D0),
}


def rebuild(root):
    models = {}
    for folder, glob in (("date90/x86_64-unknown-linux-gnu", "alt_state_decode_bin-*.rcgu.o.rcgu.o"),
                         ("two", "p06rows_bin-*.rcgu.o.rcgu.o")):
        for path in sorted((root/folder/"release/deps").glob(glob)):
            data = path.read_bytes()
            if data[:4] != b"\x7fELF" or b"9visit_map" not in data:
                continue
            obj = uc.Object(data)
            for names, sec, off, n in obj.functions():
                if n not in MODELS or (folder == "two") != (n >= 718):
                    continue
                for name in names:
                    if not all(token in name for token in (MODELS[n][0], "9visit_map", "7StrRead")):
                        continue
                    models.setdefault(n, []).append((obj, sec, off, n, name, list(names)))
    rows = []
    for a, n in SIZES.items():
        require(len(models.get(n, [])) == 1, f"unique source visitor {n}")
        rows.append({**lib["record"](a, MODELS[n][0], models[n]), "packet": HERE.name})
    return dict(target_sha256=uc.SHA256, rows=rows)


def place(row, image, ref):
    a = row["start"]
    n, _, _, _, _, _, grow, _ = PLAN[a]
    marker, _, _, _, helper = MODELS[n]
    require(row["model"] == marker and marker in row["symbol"] and row["symbol"] in row["aliases"]
            and row["packet"] == HERE.name, "source identity")
    code = bytearray.fromhex(row["body"])
    linked = image.body(a, n)
    operands = lib["references"](lib["decoder"](), linked, a)
    require(list(operands) == [p for p, _ in row["relocations"]], "operand positions")
    fields = {f["offset"]: f for f in ref["fields"]}
    # The earlier second book record already resolved both resume calls.
    if a == 0x3763F50:
        # The historical copy describes linked PC-relative fields uniformly
        # as PC32. Distinguish branches, slots and data in the new object.
        for p, f in fields.items():
            require(f["kind"] == 2 and f["encoding"] in ("pc32_call_jmp", "modrm_rip"),
                    "second book field")
            kind = 4 if f["encoding"] == "pc32_call_jmp" else 9 if "got_target" in f else 2
            fields[p] = {**f, "kind": kind}
        for p in (773, 800):
            require(p not in fields, "duplicate resume")
            fields[p] = dict(kind=4, addend=-4, destination="0x63f0a50")
    require(set(fields) == set(operands), "historical field positions")
    for (p, k), add, sym in zip(row["relocations"], row["addends"], row["names"], strict=True):
        field = fields[p]
        dest = int(field["destination"], 16)
        require((k, add, operands[p]) == (field["kind"], field["addend"], dest) and add == -4,
                f"linked operand {a:#x}+{p:#x}")
        if k == 9:
            require(image.slots[dest] == field["got_target"], "slot target")
            if "grow_one" in sym:
                require(dest == grow and image.slots[dest] == hex(helper), "growth helper")
        elif k == 4:
            require(dest == 0x63F0A50 if sym == "_Unwind_Resume" else dest in image.fdes, "direct helper")
        else:
            require(k == 2 and dest in (0x5F7454, 0x79DCE8), "diagnostic address")
            pos = image._offset(".rodata", dest)
            require(image.data[pos:pos+13] == b"duplicate key", "diagnostic")
        struct.pack_into("<i", code, p, dest-a-p-4)
    require(grow in operands.values() and sum("grow_one" in s for s in row["names"]) == 1, "growth slot")
    require(code == linked and sha256(code).hexdigest() == ref["target_body_sha256"], "placed body")
    return [hex(dest) for dest in operands.values()]


def context(image, a):
    n, parent, site, key, value, inner, _, ctor = PLAN[a]
    _, k, v, c, _ = MODELS[n]
    checked = {}

    def check(body, start, pos, op, arg):
        require(body.get(pos) == (op, arg), f"instruction {pos:#x}")
        checked[hex(pos)] = [hex(start), op, arg]

    def visit(off, op, arg):
        check(body, a, a+off, op, arg)

    check(instructions(image, parent), parent, site, "call", hex(a))
    body = instructions(image, a)
    visit(k, "call", hex(key))
    visit(v, "call", hex(value))
    visit(c, "call", hex(ctor))
    dest = instructions(image, value)
    offset = {462: 0x91, 511: 0x8D, 718: 0x88, 810: 0x96}[n]
    check(dest, value, value+offset, "call", hex(inner))
    if n in (462, 511):
        small = n == 462
        require(image.frame(key)["range"] == (107 if key == 0x1DB9C90 else 188), "date key")
        visit(0x55, "lea", "rcx, [r12 + r12*2]" if small else "rcx, [r12 + r12*4]")
        visit(k+5, "cmp", "dword ptr [rsp + 0x20], 1" if small else "dword ptr [rsp + 0x50], 1")
        visit(k+10, "je", hex(a+(0xE4 if small else 0x112)))
        visit(k+12, "mov", "r12d, dword ptr [rsp + 0x24]" if small else "r13d, dword ptr [rsp + 0x54]")
        visit(k+17, "test", "r12, r12" if small else "r13, r13")
        visit(k+20, "je", hex(a+(0xC0 if small else 0x119)))
        shl = 0x161 if small else 0x191
        visit(shl, "shl", "rax, 3")
        visit(shl+4, "lea", "rsi, [rax + rax*2]" if small else "rsi, [rax + rax*4]")
        if small:
            visit(0x96, "cmp", "byte ptr [rsp + 0x40], 0")
            visit(0x9B, "jne", hex(a+0x138))
        else:
            visit(0xBC, "movzx", "ebx, byte ptr [rsp + 0x48]")
            visit(0xC1, "cmp", "bl, 2")
            visit(0xC4, "je", hex(a+0x167))
    elif n == 810:
        visit(0x65, "imul", "rcx, rbx, 0x70")
        visit(0xF6, "call", "0x421a240")
        visit(0x137, "cmp", "rax, qword ptr [rsp + 0x48]")
        visit(0x13C, "je", hex(a+0x1CE))
        converter = 0x3877250 if a == 0x3743370 else 0x3877390
        check(dest, value, value+0xCE, "call", hex(converter))
    else:
        visit(0xC2, "call", "0x421a9d0")
        visit(0xEA, "cmp", "qword ptr [rsp + 0x20], r12")
        visit(0xEF, "je", hex(a+0x1A0))
    return checked


def compare(doc, image):
    prior = json.loads(prev["PRIOR"].read_bytes())
    require(doc["target_sha256"] == prior["target"]["sha256"] == uc.SHA256, "target digest")
    refs = {r["start"]: r for r in prior["records"] if r["start"] in SIZES}
    rows = doc["rows"]
    ledger = shared["check"](rows, image, SIZES)
    sources, observed = {}, {}
    for row in rows:
        a = row["start"]
        model = sources.setdefault(SIZES[a], row)
        require({**model, "start": a} == row, "single compiler source per layout")
        observed[hex(a)] = dict(operands=place(row, image, refs[a]), instructions=context(image, a))
    return ledger, dict(target_sha256=uc.SHA256, readers=observed)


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
          "checked instructions", sum(len(r["instructions"]) for r in observed["readers"].values()))


if __name__ == "__main__":
    main()
