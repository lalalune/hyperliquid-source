"""RE-001 #3906 / RE-002 #11364. Check entry handoffs and retain cleanup on #115."""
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
PRIOR = HERE.with_name("RE-001-node115-agy-foundation-relocation-fields")/"records.json"
lib = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-smallmap")/"replay.py"))
uc, shared, require = (lib[k] for k in ("uc", "shared", "require"))
imports = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-inserts")/"replay.py"))["imports"]
PLAN = {
    0x3CC80A0: ("sub", 798, "5entry17"),
    0x3CC83C0: ("duration", 994, "5entry17"),
    0x3CCFA20: ("time", 1543, "5entry17"),
    0x3CD31A0: ("refs", 940, "5entry17"),
    0x3CD5C20: ("flag", 1552, "5entry17"),
    0x3CE9C80: ("spot8", 933, "6retain17"),
    0x3CEA900: ("leverage8", 934, "6retain17"),
    0x3F189F0: ("window.o", 419, "14or_insert_with"),
    0x4DA5D60: ("first/task.o", 554, "14or_insert_with"),
    0x4DA64E0: ("lazy.o", 505, "14or_insert_with"),
    0x4DA6AB0: ("first/writer.o", 457, "14or_insert_with"),
    0x4DCCA20: ("lookup8", 402, "5entry17"),
}
SIZES = {a: n for a, (_, n, _) in PLAN.items()}
CONTROLS = {0x3CE9C80: "spot16", 0x3CEA900: "leverage16", 0x4DCCA20: "lookup16"}
# Parent, two call PCs, entry, consumer, common landing offset (None for no LSDA).
PAIRS = [
    (0x4469DE0, 0x446A471, 0x446A47E, 0x3CC80A0, 0x3F195E0, 2592),
    (0x469E2E0, 0x469E674, 0x469E67E, 0x3CC80A0, 0x3F195E0, 2151),
    (0x469E2E0, 0x469E76E, 0x469E778, 0x3CC80A0, 0x3F195E0, 2151),
    (0x366F900, 0x366FB10, 0x366FB18, 0x3CC83C0, 0x3F15C10, None),
    (0x38BA5D0, 0x38BACBC, 0x38BACC9, 0x3CC83C0, 0x3F15C10, 2934),
    (0x433D930, 0x433D961, 0x433D969, 0x3CC83C0, 0x3F15C10, None),
    (0x366F430, 0x366F7E0, 0x366F7EB, 0x3CD31A0, 0x3F189F0, 1204),
    (0x36CB770, 0x36CB9CB, 0x36CB9D3, 0x3CCFA20, 0x3F16920, None),
    (0x446C200, 0x446D272, 0x446D27F, 0x3CD5C20, 0x3F18F90, 20752),
    (0x446C200, 0x446D3C5, 0x446D3D7, 0x3CD5C20, 0x3F18F90, 20684),
    (0x57E73D0, 0x57E75F4, 0x57E7624, 0x4DCCA20, 0x4DA64E0, 780),
    (0x5B298D0, 0x5B299BA, 0x5B299D2, 0x4DCA370, 0x4DA5D60, 0),
    (0x514EF40, 0x514F907, 0x514F91C, 0x4DCB0D0, 0x4DA6AB0, 5995),
    (0x57D4AF0, 0x57D5069, 0x57D507E, 0x4DCB0D0, 0x4DA6AB0, 2670),
]


def extract(root, a, model):
    _, size, marker = PLAN[a]
    pattern = "sampler.sampler.*rcgu.o" if model.startswith("lookup") else "libentry.entry.*rcgu.o"
    paths = [root/model] if model.endswith(".o") else sorted((root/model).glob(pattern))
    hits = []
    for path in paths:
        obj = uc.Object(path.read_bytes())
        for names, sec, off, n in obj.functions():
            for name in names:
                if n == size and marker in name:
                    hits.append((obj, sec, off, n, lib["label"](name), sorted(map(lib["label"], names))))
    require(len(hits) == 1, "ambiguous or missing function "+model)
    row = lib["record"](a, model, hits)
    row["packet"] = HERE.name
    return row


def rebuild(root):
    return dict(target_sha256=uc.SHA256, rows=[extract(root, a, model) for a, (model, *_) in PLAN.items()],
                controls=[extract(root, a, model) for a, model in CONTROLS.items()])


def instructions(image, parent):
    n = image.frame(parent)["range"]
    return {pc: (op, arg) for pc, _, op, arg in lib["decoder"]().disasm_lite(image.body(parent, n), parent)}


def handoff(image, parent, first, second, entry, consumer, landing):
    ins = instructions(image, parent)
    require(ins[first] == ("call", hex(entry)) and ins[second] == ("call", hex(consumer)), "paired calls")
    require(entry in image.fdes and consumer in image.fdes, "callee boundaries")
    pc = max(p for p in ins if p < first and ins[p][1].startswith("rdi, "))
    source = ins[pc]
    require(source[0] in ("lea", "mov"), "entry buffer")
    middle = [ins[p] for p in ins if first < p < second]
    require([i for i in middle if i[1].startswith("rdi, ")] == [source], "different entry buffer")
    # Only the stack pointer or a callee-saved register carries the buffer.
    base = "rsp" if source[0] == "lea" else source[1].split(", ")[1]
    require(source[1].startswith("rdi, [rsp + ") if base == "rsp" else
            base in ("rbp", "r12", "r13", "r15"), "buffer base")
    for p, (op, arg) in ins.items():
        if pc < p < second and p != first:
            require(op in ("lea", "mov", "movzx", "movabs") and not arg.startswith((base+",", "edi,", "dil,")),
                    "nonlinear handoff")
    sites = image.frame(parent)["sites"]
    if landing is None:
        require(sites is None, "unexpected LSDA")
    else:
        require(any(lo <= first-parent and second+5-parent <= lo+n and pad == landing and action == 0
                    for lo, n, pad, action in sites), "shared cleanup")
    return dict(parent=hex(parent), first=hex(first), entry=hex(entry), second=hex(second),
                consumer=hex(consumer), buffer=" ".join(source), landing_offset=landing)


def semantics(image):
    ref, window = 0x3CD31A0, 0x3F189F0
    lookup, insert = instructions(image, ref), instructions(image, window)
    require(lookup[ref+0x17] == ("mov", "rbx, rdi") and
            lookup[ref+0x16A] == ("mov", "byte ptr [rbx], 2") and
            lookup[ref+0x316] == ("mov", "byte ptr [rbx], 3"), "entry tags")
    for offset, op, arg in [
        (0x10, "movzx", "ebp, byte ptr [rdi]"), (0x13, "cmp", "bpl, 3"),
        (0x17, "jne", hex(window+0x3C)), (0x24, "je", hex(window+0x11F)),
        (0x2A, "imul", "rax, rax, 0x38"), (0x37, "jmp", hex(window+0x17C)),
        (0x59, "mov", "esi, 3"), (0x5E, "call", "0x36738e0"),
        (0x63, "cmp", "bpl, 2"), (0x67, "jne", hex(window+0xC3)),
        (0xAF, "call", "0x454bf20"), (0xFD, "call", "0x3709690"),
    ]:
        require(insert[window+offset] == (op, arg), "lazy window dispatch")
    for a, parent, call, step, resume in [
        (0x3CE9C80, 0x3914F90, 0x391501B, 0x3905A40, 0x3A0),
        (0x3CEA900, 0x3EC0880, 0x3EC08DF, 0x390ECA0, 0x3A1),
    ]:
        require(instructions(image, parent)[call] == ("call", hex(a)), "retain caller")
        body = instructions(image, a)
        protected = [(lo, n, pad, action) for lo, n, pad, action in image.frame(a)["sites"] if pad]
        require(protected == [(0x180, 11, 0x38A, 0), (0x350, 11, 0x388, 0)], "retain pads")
        for lo, *_ in protected:
            require(body[a+lo+6] == ("call", hex(step)), "retain iterator")
        require(body[a+0x388] == ("jmp", hex(a+(0x38A if resume == 0x3A0 else 0x38D))) and
                body[a+resume-10] == ("movups", "xmmword ptr [rbx + 0x10], xmm1") and
                body[a+resume-6] == ("movups", "xmmword ptr [rbx], xmm0") and
                body[a+resume-3] == ("mov", "rdi, rax") and
                body[a+resume] == ("call", "0x63f0a50"), "retain restoration")


def place(image, row, ref):
    a = row["start"]
    model, n, marker = PLAN[a]
    require(row["model"] == model and row["packet"] == HERE.name and
            marker in row["symbol"] and row["symbol"] in row["aliases"], "source model")
    raw = bytearray.fromhex(row["body"])
    require(sha256(raw).hexdigest() == ref["source_body_sha256"] and ref["end"] == a+n, "source body")
    linked = image.body(a, n)
    fields = lib["references"](lib["decoder"](), linked, a)
    require(list(fields) == [p for p, _ in row["relocations"]], "instruction operands")
    for (p, k), add, sym, field in zip(row["relocations"], row["addends"], row["names"], ref["fields"], strict=True):
        dest = fields[p]
        require((p, k, add, hex(dest)) == (field["offset"], field["kind"], field["addend"], field["destination"])
                and add == -4, "placement differs")
        if k == 4:
            require(dest == 0x63F0A50 if sym == "_Unwind_Resume" else dest in image.fdes, "direct helper")
        elif k == 9:
            got = field.get("got_target")
            require(image.slots.get(dest) == got if got else dest == 0x64DF508 and "memcpy" in sym, "GOT target")
        elif k == 2 and field["section"] == ".text":
            require((a, p, dest) == (0x4DA5D60, 98, 0x5616320) and "Display" in sym and
                    image.frame(dest)["range"] == 19, "display pointer")
        else:
            require(k == 2 and field["section"] in (".rodata", ".data.rel.ro"), "data operand")
            image._offset(field["section"], dest)
        struct.pack_into("<i", raw, p, dest+add-(a+p))
    require(raw == linked and sha256(raw).hexdigest() == ref["target_body_sha256"], "placed bytes")


def compare(doc, image):
    prior = json.loads(PRIOR.read_bytes())
    require(doc["target_sha256"] == prior["target"]["sha256"] == uc.SHA256, "target digest")
    refs = {r["start"]: r for r in prior["records"] if r["start"] in PLAN}
    ledger = shared["check"](doc["rows"], image, SIZES)
    imports(image)
    semantics(image)
    calls = [handoff(image, *pair) for pair in PAIRS]
    rows = {r["start"]: r for r in doc["rows"]}
    for a, row in rows.items():
        place(image, row, refs[a])
    require([c["start"] for c in doc["controls"]] == list(CONTROLS), "missing control")
    for c in doc["controls"]:
        a = c["start"]
        source = rows[a]
        frame = shared["decode"](c["frame"])
        expected = {**source, "model": CONTROLS[a], "fde_bytes": source["fde_bytes"]+4,
                    "frame": {**source["frame"], "cfa": source["frame"]["cfa"]+"00000000"},
                    "record": shared["ledger"].frame_digest(frame)}
        require(c == expected and list(uc.differences(frame, image.frame(a))) == ["cfa"], "padding control")
    return ledger, calls


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing requires fresh objects")
    records = HERE/"records.json"
    doc = rebuild(args.objects) if args.objects else json.loads(records.read_bytes())
    ledger, calls = compare(doc, uc.load_target())
    for path, data in [(records, json.dumps(doc, indent=2)+"\n"), (HERE/"results.tsv", ledger),
                       (HERE/"handoffs.json", json.dumps(calls, indent=2)+"\n")]:
        if args.write:
            path.write_bytes(data.encode())
        require(path.read_bytes() == data.encode(), path.name)
    print("Linux x86-64 node #115", uc.SHA256)
    print("Fresh compiler objects" if args.objects else "Saved compiler records")
    for r in doc["rows"]:
        print(hex(r["start"]), r["model"], SIZES[r["start"]], "bytes, unwind equal")
    print(sum(SIZES.values()), "placed bytes,", sum(len(r["relocations"]) for r in doc["rows"]),
          "operands,", len(calls), "entry pairs,", len(CONTROLS), "excluded CFA mismatches")


if __name__ == "__main__":
    main()
