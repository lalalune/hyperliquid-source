"""RE-001 #3906 / RE-002 #11364. Production startup, disk checks and watch-list dispatch."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct

import capstone as cs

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
    from hashlib import sha256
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

lib = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-smallmap") / "replay.py"))
shared, uc, require, references = (lib[k] for k in ("shared", "uc", "require", "references"))
START, NAMED = 0x1534ED0, 0x15D6230
CHECK, USAGE = 0x155FAE0, 0x15643A0
LIST, TWIN, DROP = 0x1565360, 0x1568840, 0x153E360
PLAN = {
    START: ("production", 283, "production5start"),
    CHECK: ("disk", 297, "5sched5check"),
    USAGE: ("disk", 630, "5sched7summary"),
    LIST: ("watch", 255, "7Monitor7watched"),
    TWIN: ("watch", 255, "7Monitor7watched"),
    NAMED: ("production", 224, "production5named"),
    DROP: ("watch", 143, "8IntoIter"),
}
WATCH = [0x64DF480, 0x64DF480, 0x4677E1, DROP, 0x64DF490, 0x64DF498, 0x64DF4A0, 0x63F0A50]
CALLS = [
    (0x2AEAEF0, 0x2AEB311, 0x64E0EB8, START),
    (0x2CB6500, 0x2CB6921, 0x64E0EB8, START),
    (0x15B91D0, 0x15B91FD, 0x64E11A0, CHECK),
    (0x155F8D0, 0x155F99F, 0x64E1178, 0x1565F40),
]


def rebuild(root, image):
    objects = {}
    rows = []
    for a, (model, n, _) in PLAN.items():
        if model not in objects:
            prefix = "app.watch." if model == "watch" else "watch.sched."
            objects[model] = [uc.Object(p.read_bytes()) for p in sorted((root/model).glob(prefix+"*.rcgu.o"))]
        candidates = [(obj, s, off, n, names[0], names)
                      for obj in objects[model] for names, s, off, size in obj.functions()
                      if size == n and uc.same_code(*obj.body(s, off, n), image.body(a, n))]
        require(len(candidates) == 1, f"{model} {a:#x} candidate")
        record = lib["record"](a, model, candidates)
        record["packet"] = HERE.name
        rows.append(record)
    return dict(target_sha256=uc.SHA256, rows=rows[:-1], cleanup=rows[-1])


def context(image, md):
    calls = {}
    for a, pc, slot, target in CALLS:
        require(pc+6 <= a+image.frame(a)["range"], "caller extent")
        ins = list(md.disasm(image.body(a, pc+6-a), a))[-1]
        require(ins.address == pc and ins.mnemonic == "call" and ins.size == 6 and
                ins.bytes[:2] == b"\xff\x15" and pc+6+ins.disp == slot, "indirect call")
        require(image.slots.get(slot) == hex(target), "slot destination")
        calls[hex(pc)] = [hex(slot), hex(target)]
    table = 0x63FE5B8
    pos = image._offset(".data.rel.ro", table)
    require(struct.unpack_from("<6Q", image.data, pos) == (0, 0, 1, 0, 0, 0), "client vtable")
    slots = [image.slots.get(table+i) for i in (24, 32, 40)]
    require(slots == list(map(hex, (TWIN, LIST, LIST))), "client methods")
    a = 0x1565F40
    ins = {pc: (mn, op) for pc, _, mn, op in md.disasm_lite(image.body(a, image.frame(a)["range"]), a)}
    require(ins[0x1566881] == ("call", "qword ptr [rax + 0x28]"), "watch-list dispatch")
    require(ins[0x156776A] == ("call", hex(DROP)), "shared cleanup")
    return dict(calls=calls, methods=slots)


def bindings():
    prior = {}
    for model in ("disk", "production"):
        folder = HERE.with_name("RE-001-node115-foundation-"+model)
        doc = json.loads((folder/"records.json").read_bytes())
        require(doc["target_sha256"] == uc.SHA256, "prior target")
        for r in doc["records"]+doc["rechecked"]:
            if r["start"] in PLAN:
                prior[r["start"]] = r
    require(set(prior) == {START, NAMED, CHECK, USAGE}, "prior set")
    return prior


def anon(name):
    # Anonymous constant labels change with the partition. Keep the ordinal.
    return re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", name)


def destinations(row, rows, prior, image):
    a = row["start"]
    if a == DROP:
        require(row["names"] == ["_rjem_sdallocx"]*2, "free slots")
        return [0x64DF4A0]*2
    if a in (LIST, TWIN):
        require(row["names"][3] == rows[DROP]["symbol"] and row["names"][-1] == "_Unwind_Resume", "drop symbol")
        require("anon." in row["names"][2], "path symbol")
        path = b"/tmp/zip_and_upload_ren"
        pos = image._offset(".rodata", WATCH[2])
        require(image.data[pos:pos+len(path)] == path, "watch literal")
        for name, d in zip(row["names"], WATCH, strict=True):
            if d in lib["GOT"]:
                target, role = lib["GOT"][d]
                require(image.slots.get(d) == hex(target) and role in name, "watch slot")
        return WATCH
    ref = prior[a]
    require(sha256(bytes.fromhex(row["body"])).hexdigest() == ref["source_body_sha256"], "prior body")
    out = []
    for (p, _), name, binding in zip(row["relocations"], row["names"], ref["bindings"], strict=True):
        require(binding["offset"] == p and anon(name) in anon(binding["symbol"]), "prior symbol")
        d = binding["destination"]
        if "resolved" in binding:
            require(image.slots.get(d) == hex(binding["resolved"]), "prior GOT destination")
        out.append(d)
    return out


def place(row, dest, image, md):
    a = row["start"]
    model, n, marker = PLAN[a]
    require(row["packet"] == HERE.name and row["model"] == model and marker in row["symbol"], "model")
    require(row["fde_bytes"] == 16+len(bytes.fromhex(row["frame"]["cfa"])), "object frame size")
    raw = bytearray.fromhex(row["body"])
    for (p, k), add, d in zip(row["relocations"], row["addends"], dest, strict=True):
        # ARGUMENTS + 24 selects its state word. The relocation is against the base.
        delta = 24 if d == 0x64F01D8 else 0
        require(add == delta-4 and (not delta or k == 2), "ELF addend")
        require(k in (2, 4, 9) and raw[p:p+4] == bytes(4), "ELF operand")
        struct.pack_into("<i", raw, p, (d-delta)+add-(a+p))
    require(raw == image.body(a, n), "placed code")
    require(list(references(md, bytes(raw), a).items()) ==
            [(i, d) for (i, _), d in zip(row["relocations"], dest, strict=True)], "decoded operands")
    return dict(sha256=sha256(raw).hexdigest(), destinations=list(map(hex, dest)))


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target")
    md = lib["decoder"]()
    summary = context(image, md)
    ledger = shared["check"](doc["rows"], image, {a: n for a, (_, n, _) in PLAN.items() if a != DROP})
    shared["check"]([doc["cleanup"]], image, {DROP: 143})
    rows = {r["start"]: r for r in [*doc["rows"], doc["cleanup"]]}
    require({**rows[LIST], "start": TWIN} == rows[TWIN], "watch twins")
    require(rows[START]["names"][5] == rows[NAMED]["symbol"], "startup edge")
    require(rows[CHECK]["names"][1] == rows[USAGE]["symbol"], "usage edge")
    prior = bindings()
    summary["placed"] = {hex(a): place(r, destinations(r, rows, prior, image), image, md)
                         for a, r in rows.items()}
    require(sum(len(r["relocations"]) for r in rows.values()) == 85, "operand count")
    return summary, ledger


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing needs compiler objects")
    image = uc.load_target()
    records = HERE/"records.json"
    doc = rebuild(args.objects, image) if args.objects else json.loads(records.read_bytes())
    summary, ledger = compare(doc, image)
    for path, data in ((records, json.dumps(doc, indent=2)+"\n"),
                       (HERE/"placements.json", json.dumps(summary, indent=2)+"\n"),
                       (HERE/"results.tsv", ledger)):
        if args.write:
            path.write_bytes(data.encode())
        require(path.read_bytes() == data.encode(), path.name)
    print("Linux x86-64 node #115", uc.SHA256)
    print("Recompiled objects" if args.objects else "Saved records", "match this packet.")
    for row in doc["rows"]:
        print(hex(row["start"]), row["model"], row["frame"]["range"], "bytes, unwind equal,",
              len(row["relocations"]), "fields")
    print("6 Foundation frames, 1944 placed bytes. Shared 143-byte cleanup also matches.")
    print("85 operands. Client table +24, +32 and +40 dispatch to", *summary["methods"])


if __name__ == "__main__":
    main()
