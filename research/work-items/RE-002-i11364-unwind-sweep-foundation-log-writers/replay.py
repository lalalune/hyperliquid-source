"""RE-001 #3906 / RE-002 #11364. Logger admission, stream construction and writer replacement."""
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
PERIOD, STATE, ACC, SWITCH, WRITE, OPEN = 0x14C4770, 0x1544B00, 0x1545D20, 0x1546000, 0x1546380, 0x1546700
PLAN = {
    PERIOD: (349, "roots/driver.driver.*.rcgu.o", "6period17"),
    STATE: (2184, "state/app.crit.*.rcgu.o", "9configure0E4call"),
    ACC: (394, "acc/16/driver.measured.*.rcgu.o", "11Accumulator11with_stream17"),
    SWITCH: (883, "hourly/daily.daily.*.rcgu.o", "11into_hourly17"),
    WRITE: (486, "inputs/body/hl-*.base-*.rcgu.o", "6Writer5bytes17"),
    OPEN: (874, "roots/daily.daily.*.rcgu.o", "10open_daily17"),
}
SIZES = {a: spec[0] for a, spec in PLAN.items()}
CONTROLS = {PERIOD: "period", OPEN: "open"}


def extract(root, a, folder=None):
    n, pattern, marker = PLAN[a]
    items = []
    if folder:
        pattern = folder+"/"+pattern.split("/")[1]
    for path in sorted(root.glob(pattern)):
        data = path.read_bytes()
        if marker.encode() not in data:
            continue
        obj = uc.Object(data)
        for names, sec, off, size in obj.functions():
            for name in names:
                if marker in name and size == n:
                    items.append((obj, sec, off, size, name, list(names)))
    return {**lib["record"](a, folder or marker, items), "packet": HERE.name}


def rebuild(root):
    return dict(target_sha256=uc.SHA256, rows=[extract(root, a) for a in PLAN],
                controls=[extract(root, a, folder) for a, folder in CONTROLS.items()])


def sources():
    # A later relocation pass used a partly placed Accumulator object.
    # Restore all fields from the original object before comparison.
    prior = json.loads(prev["PRIOR"].read_bytes())
    require(prior["target"]["sha256"] == uc.SHA256, "field target")
    refs = {}
    for r in prior["records"]:
        if r["start"] in (STATE, PERIOD, WRITE):
            fields = {f["offset"]: (f["kind"], f["addend"], int(f["destination"], 16),
                                    int(f["got_target"], 16) if f.get("got_target") else None)
                      for f in r["fields"]}
            refs[r["start"]] = r["source_body_sha256"], fields
    for a, folder in ((ACC, "accumulator"), (OPEN, "daily-liner/open"), (SWITCH, "daily-liner/hourly")):
        doc = json.loads((HERE.parent/("RE-001-node115-foundation-"+folder)/"records.json").read_bytes())
        require(doc["target_sha256"] == uc.SHA256, "original target")
        r = next(r for r in doc["records"] if r["start"] == ACC) if a == ACC else doc
        require(r["start"] == a and r["end"]-a == SIZES[a], "original range")
        fields = {}
        for f, binding in zip(r["relocations"], r["bindings"], strict=True):
            p = f["offset"]
            require(p == binding["offset"] and p not in fields, "binding order")
            fields[p] = f["kind"], f["addend"], binding["destination"], binding.get("resolved")
        refs[a] = r["source_body_sha256"], fields
    return refs


def place(row, image, source):
    a = row["start"]
    n, _, marker = PLAN[a]
    require(marker in row["symbol"] and row["model"] == marker and row["packet"] == HERE.name,
            "compiler function")
    digest, fields = source
    code = bytearray.fromhex(row["body"])
    require(sha256(code).hexdigest() == digest, "original unplaced body")
    linked = image.body(a, n)
    operands = lib["references"](lib["decoder"](), linked, a)
    require(list(operands) == list(fields) == [p for p, _ in row["relocations"]], f"fields {a:#x}")
    for (p, k), add, name in zip(row["relocations"], row["addends"], row["names"], strict=True):
        kind, old_add, dest, resolved = fields[p]
        require((k, add, operands[p]) == (kind, old_add, dest) and add == -4, f"placement {a:#x}+{p}")
        if k == 9:
            if dest == 0x64DF508:
                require(resolved in ("memcpy", None) and name == "memcpy", "import name")
            else:
                require(image.slots[dest] == hex(resolved), f"slot {dest:#x}")
        elif k == 4:
            require(dest == 0x63F0A50 if name == "_Unwind_Resume" else dest in image.fdes, "callee")
        else:
            require(k == 2, "other relocation")
        struct.pack_into("<i", code, p, dest+add-a-p)
    require(code == linked, "placed bytes")
    return {hex(p): hex(dest) for p, dest in operands.items()}


def edges(image):
    # Each caller has a distinct buffer location. Preserve the actual
    # cleanup range across the two calls, including at the second caller.
    saved = {}
    for a, first, second, buf, site in (
        (ACC, 0x1545DCB, 0x1545DDE, 0x10, (163, 33, 332, 0)),
        (0x5A70F30, 0x5A70FCE, 0x5A70FDC, 0x48, (150, 28, 233, 0)),
    ):
        ins = instructions(image, a)
        operand = f"[rsp + {buf:#x}]"
        require(ins[first-8] == ("lea", "rdi, "+operand), "daily output")
        middle = [v for pc, v in ins.items() if first < pc < second]
        require(middle == ([("lea", "rdi, [rsp + 0xc0]"), ("lea", "rsi, "+operand)] if a == ACC
                           else [("lea", "rsi, "+operand), ("mov", "rdi, rbx")]), "daily handoff")
        require(site in image.frame(a)["sites"] and site[0] <= first-a and second-a+6 == site[0]+site[1],
                "daily cleanup")
        saved[hex(a)] = dict(buffer=operand, cleanup=list(site))
    md = lib["decoder"]()
    def ops(a):
        return {i.address: i for i in md.disasm(image.body(a, image.frame(a)["range"]), a)}

    streams = [(ACC, 0x1545DCB, 0x64E0F98, OPEN), (ACC, 0x1545DDE, 0x64E0FA0, SWITCH),
               (0x5A70F30, 0x5A70FCE, 0x64E0F98, OPEN), (0x5A70F30, 0x5A70FDC, 0x64E0FA0, SWITCH),
               (0x54283F0, 0x542842E, 0x64E0FA8, WRITE), (0x54284B0, 0x542862B, 0x64E0FA8, WRITE),
               (WRITE, 0x15463B2, 0x64E0F80, 0x1546570), (WRITE, 0x1546445, 0x64E0020, 0x14C3B30)]
    for a, pc, slot, target in streams:
        i = ops(a)[pc]
        require(i.mnemonic == "call" and "[rip" in i.op_str and pc+i.size+i.disp == slot
                and image.slots[slot] == hex(target), f"writer call {pc:#x}")
    i = ops(0x14C3B30)[0x14C3B6D]
    require(i.mnemonic == "mov" and i.op_str.startswith("r13, qword ptr [rip")
            and i.address+i.size+i.disp == 0x64E0030 and image.slots[0x64E0030] == "0x64efce0"
            and image.slots[0x64EFCE0] == hex(PERIOD), "period cell")
    writer = instructions(image, WRITE)
    require(writer[0x15463F5] == ("lea", "rbx, [r14 + 0x48]")
            and writer[0x1546438] == ("lea", "rdi, [rsp + 0x30]")
            and writer[0x154644B] == ("mov", "rdi, rbx")
            and writer[0x154644E] == ("call", "0x154f2a0"), "release old writer")
    sites = image.frame(WRITE)["sites"]
    require(sites == [(0, 203, 0, 0), (203, 8, 434, 0), (211, 275, 0, 0)], "release cleanup")
    normal = [op for pc, op in writer.items() if 0x1546453 <= pc < 0x154647F]
    unwind = [op for pc, op in writer.items() if WRITE+434 <= pc < 0x154655E]
    require(normal == unwind and len(normal) == 10 and all(m == "movups" for m, _ in normal)
            and writer[0x1546561] == ("call", "0x63f0a50"), "replacement copy")
    admission = instructions(image, 0x154C2C0)
    require(admission[0x154C44E] == admission[0x154C462] == ("call", hex(STATE))
            and admission[0x154C458] == admission[0x154C4B9] == ("call", "0x156f3b0"), "state calls")
    state_sites = image.frame(0x154C2C0)["sites"]
    require(state_sites[3:5] == [(395, 8, 497, 0), (403, 97, 0, 0)], "state cleanup")
    config = instructions(image, STATE)
    require(config[0x1544BF1] == config[0x1544F6A] == config[0x1544FD3] == ("call", "0x1552ab0")
            and config[0x1544E04] == ("call", "0x15a6510")
            and instructions(image, 0x15A6510)[0x15A6556] == ("call", "0x15a3b90"), "logger config")
    return dict(constructors=saved, stream_calls=[list(map(hex, r)) for r in streams],
                replacement=[" ".join(op) for op in normal], state_cleanup=[list(s) for s in state_sites[3:5]])


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target")
    prev["imports"](image)
    rows = doc["rows"]
    ledger = shared["check"](rows, image, SIZES)
    refs = sources()
    placed = {hex(r["start"]): place(r, image, refs[r["start"]]) for r in rows}
    by_start = {r["start"]: r for r in rows}
    require([r["start"] for r in doc["controls"]] == list(CONTROLS), "controls")
    for old in doc["controls"]:
        a = old["start"]
        new = by_start[a]
        require(old["body"] == new["body"] and old["relocations"] == new["relocations"]
                and old["fde_bytes"] == new["fde_bytes"] + 4
                and old["frame"] == {**new["frame"], "cfa": new["frame"]["cfa"]+"00000000"},
                "original padding")
    return ledger, dict(target_sha256=uc.SHA256, placed=placed, edges=edges(image))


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
                       (HERE/"edges.json", json.dumps(observed, indent=2)+"\n")]:
        if args.write:
            file.write_text(data)
        else:
            require(file.read_text() == data, "replay differs "+file.name)
    print("node #115", uc.SHA256)
    print("matching bodies and unwind records", len(SIZES), "bytes", sum(SIZES.values()))
    print("placed fields", sum(len(r["relocations"]) for r in doc["rows"]), "padding controls", len(CONTROLS))


if __name__ == "__main__":
    main()
