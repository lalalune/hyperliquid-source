"""RE-012 #3927. Check both listener vtables and keep the full poll mismatches."""
import argparse
import json
from pathlib import Path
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
W = runpy.run_path(str(HERE / "witness.py"))
ROOT, require, export = W["ROOT"], W["require"], W["PROBE"]["unwind"]
VT = runpy.run_path(str(HERE.parent / "RE-012-i3927-debug-vtables/verify.py"))
DISPATCH = runpy.run_path(str(HERE.parent / "RE-012-i3927-gossip-dispatch/verify.py"))
from unwind_compare_115 import SHA256, load_target
import byte_progress as bp

SHARD = ROOT / "research/data-windows/fp-node-runtime-connection-admission.json"
OLD = HERE.parent / "RE-001-node115-outer-connection-drops/records.json"
CASES = {"6": (0x64478B8, 0x2A9FCA0, 0x2AD6560), "5": (0x64478D8, 0x2A9E0F0, 0x2AD5980)}
digest = VT["digest"]
displacement = VT["displacement"]


def layout(build, label):
    obj = build[label]
    require(bytes.fromhex(obj["body"]) == struct.pack("<4Q", 0, 832, 8, 0), "future layout")
    drop, poll = obj["methods"]
    require([(r["offset"], r["kind"], r["addend"]) for r in (drop, poll)] ==
            [(0, 1, 0), (24, 1, 0)], "method slots")
    require(f"drop_in_place$LT$node_port_accept..serve$LT${label}_usize" in drop["name"]
            and "5serve28_" in poll["name"], "listener methods")
    parent = obj["parent"]
    field, = [f for f in parent["fields"] if f["kind"] == 2]
    require((field["offset"], field["addend"]) == (264, -4)
            and field["symbol"].startswith(".data.rel.ro")
            and bytes.fromhex(parent["body"])[261:268] == bytes.fromhex("488d1500000000"),
            "boxed future coercion")
    return drop, poll


def imports(image):
    names = [s[0] for s in image._symtab(".dynsym", ".dynstr")]
    s = image.secs[".rela.dyn"]
    rel = image.data[s["offset"]:s["offset"] + s["size"]]
    return {at: names[info >> 32] for at, info, add in struct.iter_unpack("<QQq", rel)
            if info & 0xffffffff == 6 and not add}


def bind(image, extern, bindings, field, dest):
    name, kind = field["symbol"].removeprefix(".text."), field["kind"]
    require(field["addend"] == -4, "displacement addend")
    require(bindings.setdefault(name, dest) == dest, "inconsistent field binding " + name)
    if kind == 9:
        if dest in extern:
            require(extern[dest] == name, "import")
            return name
        return image.slots[dest]
    if kind == 4:
        require(dest in image.fdes or (dest == 0x63F0A50 and name == "_Unwind_Resume"), "call target")
    else:
        require(kind == 2, "unexpected reference")
    return None


def cleanup(image, extern, bindings, old, addr, obj):
    body = bytes.fromhex(obj["body"])
    require(len(body) == image.fdes[addr]["end"] - addr == 570, "drop extent")
    target = image.body(addr, 570)
    original = old["windows"][hex(addr)]
    score = bp.compare(body, target, obj["fields"])
    require(score["relocation_qualified"] and obj["unwind"] == export(image.frame(addr)), "drop or unwind")
    placed = bytearray(body)
    for f, (at, kind, add, _, dest) in zip(obj["fields"], original["fields"], strict=True):
        require((f["offset"], f["kind"], f["addend"]) == (at, kind, add)
                and body[at:at+4] == bytes(4), "drop field")
        resolved = bind(image, extern, bindings, f, dest)
        if str(dest) in old["slots"]:
            require(resolved == hex(old["slots"][str(dest)]), "drop GOT")
        struct.pack_into("<i", placed, at, dest - addr - at - 4)
    require(placed == target, "drop placement")
    return dict(address=addr, fields=len(obj["fields"]), comparison=score,
                placed_sha256=digest(placed), unwind_equal=True)


def operands(ops):
    # Intraprocedural jumps are not compiler relocations.
    for op in ops:
        if any(x.type == cs.CS_OP_MEM and x.mem.base == cs.x86.X86_REG_RIP for x in op.operands):
            yield op.address + op.disp_offset, op
        elif op.mnemonic == "call" and op.imm_offset:
            yield op.address + op.imm_offset, op


def poll_gap(trace, extern, bindings, addr, obj, flag):
    image = trace.image
    body = bytes.fromhex(obj["body"])
    target = image.body(addr, image.fdes[addr]["end"] - addr)
    require((len(body), len(target)) == (3052, 3038), "poll extent changed")
    fields = obj["fields"]
    generated = list(operands(trace.dec.disasm(body, 0)))
    actual = [(o - addr, op) for o, op in operands(trace.frame(addr).values())]
    require(len(fields) == len(generated) == len(actual) == 75, "poll references")
    # The linker relaxed the TLS access. Independently, #115 has one
    # more panic_in_cleanup call. Do not count these as the same reference.
    extra, op = actual.pop(53)
    require(extra == 0xA8D and op.mnemonic == "call" and
            displacement(target, addr, extra) == 0x64DF4C0, "additional cleanup")
    tls = fields[30]
    require(tls["kind"] == 22 and tls["offset"] == 0x850 and "7CONTEXT" in tls["symbol"]
            and tls["addend"] == -4 and target[0x83D:0x844] == bytes.fromhex("48c7c5d0eeffff")
            and bp.relaxation_bytes(body[0x84D:0x854], target[0x83D:0x844], 3, 22, "gottpoff-ie-le") is not None,
            "Tokio context TLS")
    refs = []
    it = iter(actual)
    for i, (f, (at, source)) in enumerate(zip(fields, generated, strict=True)):
        require(at == f["offset"] and body[at:at+4] == bytes(4), "compiler operand")
        if i == 30:
            continue
        off, op = next(it)
        require(source.mnemonic == op.mnemonic and source.bytes[:at-source.address] ==
                op.bytes[:addr+off-op.address], "reference instruction")
        dest = displacement(target, addr, off)
        resolved = bind(image, extern, bindings, f, dest)
        refs.append(dict(compiler=at, target=off, destination=dest, resolved=resolved))
    require(body[0x843:0x84D] == target[0x833:0x83D] ==
            bytes.fromhex("66c78424ec340000") + struct.pack("<H", flag), "child flag and initial state")
    require("node_port6accept" in fields[19]["symbol"] and refs[19]["destination"] == 0x2AFAE20
            and "6record" in fields[26]["symbol"] and refs[26]["destination"] == 0x2D4D540
            and [r["destination"] for r in refs[42:44]] == [r[0] for r in DISPATCH["ROUTES"][flag]],
            "accept, log and scheduler calls")
    frame = export(image.frame(addr))
    differences = [k for k in frame if frame[k] != obj["unwind"][k]]
    return dict(address=addr, size=len(target), compiled=len(body), target_sha256=digest(target),
                unwind_differences=differences, first_raw_difference=next(
                    i for i, (x, y) in enumerate(zip(body, target)) if x != y),
                child_flag=flag, tls_field=0x840, tls_value=-0x1130,
                extra_cleanup_field=extra, paired_operands=refs)


def compare(image, builds):
    trace = DISPATCH["Trace"](image)
    old = json.loads(OLD.read_bytes())
    require(old["target"] == SHA256, "prior drop target")
    extern, bindings, rows = imports(image), {}, []
    for label, (table, drop_addr, poll_addr) in CASES.items():
        flag = int(label) - 5
        DISPATCH["listener"](trace, flag)
        ctor = DISPATCH["CONSTRUCTORS"][flag]
        require(displacement(image.body(ctor, 0x234), ctor, 0x22B + 5*flag) == table, "caller base")
        baseline = layout(builds["baseline"], label)
        drop, poll = layout(builds["tuned"], label)
        slots = [dict(offset=i, width=8, kind=8, addend=a) for i, a in ((0, drop_addr), (24, poll_addr))]
        rows.append(dict(address=table, role="listener " + label, caller=ctor,
                         body=builds["tuned"][label]["body"], relocations=slots,
                         baseline_sizes=[len(m["body"])//2 for m in baseline],
                         drop=cleanup(image, extern, bindings, old, drop_addr, drop),
                         poll=poll_gap(trace, extern, bindings, poll_addr, poll, flag)))
    blob, shard = VT["compare_tables"](image, rows)
    evidence = str((HERE / "records.json").relative_to(ROOT))
    for row, window in zip(rows, shard["data_windows"], strict=True):
        window.update(id=f"node115-runtime-listener-{row['address']:x}",
                      label=f"Boxed gossip {row['role']} Future table", evidence=evidence,
                      source_kind="Rust 1.95.0 ThinLTO Future table with #115 RELATIVE addends")
        window["source"]["path"] = str((HERE / "tables.bin").relative_to(ROOT))
        window["relocations"]["path"] = evidence
    return rows, blob, shard


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_target()
    path = HERE / "compiler.json"
    builds = W["rebuild"]() if args.rebuild else json.loads(path.read_bytes())
    rows, blob, shard = compare(image, builds)
    controls = VT["controls"](rows, VT["dynamic"](image))
    rec = dict(target_sha256=SHA256, tables=rows, controls=controls)
    for file, doc in [(path, builds), (HERE/"tables.bin", blob), (HERE/"records.json", rec), (SHARD, shard)]:
        raw = doc if isinstance(doc, bytes) else (json.dumps(doc, indent=2)+"\n").encode()
        if args.write:
            file.write_bytes(raw)
        require(file.read_bytes() == raw, file.name)
    print("RE-012 #3927 Linux x86-64 #115", SHA256)
    print(len(rows), "tables", len(blob), "raw-equal bytes")
    for row in rows:
        print(hex(row["address"]), "baseline sizes", row["baseline_sizes"])
        print("drop", hex(row["drop"]["address"]), row["drop"]["fields"], "fields, placed and unwind equal")
        p = row["poll"]
        print("poll", hex(p["address"]), p["compiled"], "/", p["size"], "unmatched",
              len(p["paired_operands"]), "paired operands, unwind differences", p["unwind_differences"])
    print("Rejected mutations", controls)


if __name__ == "__main__":
    check_manifest()
    main()
