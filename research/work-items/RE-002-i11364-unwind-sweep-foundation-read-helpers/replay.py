"""RE-001 #3906 and RE-002 #11364. Linux #115 command-result and cleanup edges."""
import argparse
from functools import lru_cache
from hashlib import sha256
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
lib = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-smallmap")/"replay.py"))
uc, shared, require = (lib[k] for k in ("uc", "shared", "require"))
FIND, REMOVE, AGE = 0x1501F40, 0x1502B80, 0x1505B70
WAIT, OUTPUT, ONCE, READ = 0x1535D50, 0x1535E50, 0x1535F10, 0x1536720
RETRY_WAIT, RETRY_READ = 0x1561970, 0x1561BB0
# Byte extent, object group, symbol fragment, earlier operand evidence.
PLAN = {
    FIND: (432, "find", "2fu4find", "files"),
    REMOVE: (530, "find", "2fu21remove_file_if_exists", "files"),
    AGE: (360, "age", "8file_age7fod_age", "file-age"),
    WAIT: (256, "all", "7backend7consume", "curl-wait"),
    OUTPUT: (192, "all", "7backend6output", "curl-output"),
    ONCE: (191, "all", "6driver11output_once", "curl-output-once"),
    READ: (737, "cmd3", "5probe11read_output", "command"),
    RETRY_WAIT: (562, "all", "11sleep_retry11sleep_retry", "sleep-retry"),
    RETRY_READ: (850, "all", "11sleep_retry11sleep_retry", "curl-output"),
}
CONTROLS = {WAIT: "triple4", OUTPUT: "output", READ: "command-probe"}
ONCE_SLOTS = {"read": 0x64E0960, "remove_file_if_exists": 0x64E0A28,
              "_rjem_sdallocx": 0x64DF4A0, "panic_in_cleanup": 0x64DF4C0}


def rebuild(root):
    @lru_cache(None)
    def objects(model):
        if model == "find":
            paths = (root/model/"release/deps").glob("app-*.base-*.rcgu.o")
        else:
            paths = (root/model).glob("*.rcgu.o")
        result = []
        for path in sorted(paths):
            if model != "find" and not path.name.startswith(("faprobe.faprobe.", "driver.backend.",
                                                              "driver.driver.", "probe.probe.")):
                continue
            buf = path.read_bytes()
            if buf.startswith(b"\x7fELF"):
                result.append(uc.Object(buf))
        return result

    def capture(a, model):
        n, _, marker, _ = PLAN[a]
        hits = [(o, s, off, n, names[0], names) for o in objects(model)
                for names, s, off, size in o.functions() if size == n and marker in names[0]]
        require(len(hits) == 1, f"unique {model} body for {a:#x}")
        row = lib["record"](a, model, hits)
        row["packet"] = HERE.name
        return row

    return dict(target_sha256=uc.SHA256, rows=[capture(a, PLAN[a][1]) for a in PLAN],
                controls=[capture(a, model) for a, model in CONTROLS.items()])


def bindings(a, image):
    source = PLAN[a][-1]
    folder = HERE.with_name("RE-001-node115-foundation-"+source)
    path = {"files": HERE.with_name("RE-009-node115-file-utils")/"match.json",
            "command": HERE.with_name("RE-012-node115-startup-output-1536720")/"census.json"
            }.get(source, folder/"records.json")
    doc = json.loads(path.read_bytes())
    require(doc["target_sha256"] == uc.SHA256, "reference digest")
    if a == ONCE:
        row = doc["record"]
        rel = doc["model"]["fields"]
        callee = {v["role"]: v["target"] for v in row["callees"]}
        dest = [ONCE_SLOTS.get(x["role"], callee[x["role"]]) for x in rel]
        for role, slot in ONCE_SLOTS.items():
            require(image.slots.get(slot) == hex(callee[role]), "single-attempt slot")
    else:
        row, = [r for r in doc["records"] if r["start"] == a]
        if a == READ:
            rel, dest = row["source"]["relocations"], row["destinations"]
            for slot, target in row["got"]:
                require(image.slots.get(slot) == hex(target), "command slot")
        elif source == "files":
            rel = row["relocations"]
            # The file packet gives the symbol base. The other packets give the effective address.
            dest = [int(x["destination"], 16)+x["addend"]+4 for x in rel]
        else:
            rel = row["relocations"]
            require([x["offset"] for x in rel] == [x["offset"] for x in row["bindings"]], "binding order")
            dest = [x["destination"] for x in row["bindings"]]
    require((row["start"], row["end"]) == (a, a+PLAN[a][0]), "reference extent")
    digest = (sha256(bytes.fromhex(row["source"]["body"])).hexdigest() if a == READ
              else row["source_body_sha256"])
    fields = [(x["offset"], x.get("kind", x.get("type")), x["addend"], d)
              for x, d in zip(rel, dest, strict=True)]
    return digest, fields


def references(md, raw, a):
    fields = {}
    end = a
    for op in md.disasm(raw, a):
        end = op.address+op.size
        if any(v.type == cs.CS_OP_MEM and v.mem.base == cs.x86.X86_REG_RIP for v in op.operands):
            # Check the encoded disp32 directly. Capstone reports disp_size 2 for UCOMISD.
            p = op.address-a+op.disp_offset
            require(struct.unpack_from("<i", raw, p)[0] == op.disp, "RIP displacement")
            fields[p] = end+op.disp
        elif (op.group(cs.CS_GRP_CALL) or op.group(cs.CS_GRP_JUMP)) and op.operands[0].type == cs.CS_OP_IMM:
            dest = op.operands[0].imm
            if not a <= dest < a+len(raw):
                require(op.imm_size == 4, "external branch")
                fields[op.address-a+op.imm_offset] = dest
    require(end == a+len(raw), "decode extent")
    return fields


def place(md, image, row):
    a = row["start"]
    raw = bytearray.fromhex(row["body"])
    digest, fields = bindings(a, image)
    require(sha256(raw).hexdigest() == digest, "source bytes")
    require(len(fields) == len(row["names"]), "object symbols")
    for (p, k), add, (q, kind, prior, dest) in zip(row["relocations"], row["addends"], fields, strict=True):
        require((p, k, add) == (q, kind, prior) and k in (2, 4, 9), "operand tuple")
        delta = 24 if dest in (0x64F01D8, 0x467750) else 0
        require(add == delta-4 and (not delta or k == 2), "addend")
        struct.pack_into("<i", raw, p, (dest-delta)+add-(a+p))
    require(raw == image.body(a, PLAN[a][0]), f"placed body {a:#x}")
    require(references(md, bytes(raw), a) == {p: d for p, _, _, d in fields}, "operand coverage")
    return dict(sha256=sha256(raw).hexdigest(), destinations=[hex(x[-1]) for x in fields])


def edges(md, image, rows):
    # The caller coordinate, instruction and slot must all agree. For shared
    # slots also retain every occurrence in the rebuilt callers.
    report = []
    for base, pc, slot, target in [
        (0x1567C10, 0x1567C4B, 0x64E09C8, FIND),
        (0x1567C10, 0x1567EBC, 0x64E0A50, AGE),
        (0x1567C10, 0x1567EDA, 0x64E0A50, AGE),
        (0x15880C0, 0x15882A6, 0x64E0ED0, OUTPUT),
        (FIND, 0x1501FF6, 0x64E0960, READ),
        (ONCE, 0x1535F39, 0x64E0960, READ),
        (RETRY_READ, 0x1561C3F, 0x64E0960, READ),
        (RETRY_READ, 0x1561DA2, 0x64E0960, READ),
        (WAIT, 0x1535DC7, 0x64E0A28, REMOVE),
        (OUTPUT, 0x1535E9C, 0x64E0A28, REMOVE),
        (ONCE, 0x1535F5C, 0x64E0A28, REMOVE),
        (WAIT, 0x1535D8F, None, RETRY_WAIT),
        (OUTPUT, 0x1535E6C, None, RETRY_READ),
    ]:
        require(base <= pc < base+image.frame(base)["range"], "caller FDE")
        size = 6 if slot else 5
        raw = image.body(base, pc+size-base)
        call = list(md.disasm(raw, base))[-1]
        require(call.address == pc and call.mnemonic == "call" and call.size == size, "call instruction")
        if slot:
            require(call.bytes[:2] == b"\xff\x15" and pc+size+call.disp == slot and
                    image.slots.get(slot) == hex(target), "call slot")
        else:
            require(call.bytes[0] == 0xE8 and call.op_str == hex(target), "direct retry")
        if base in rows:
            row = rows[base]
            field = [pc+size-4-base, 9 if slot else 4]
            require(field in row["relocations"], "call relocation")
            symbol = row["names"][row["relocations"].index(field)]
            if not slot:
                require(symbol == rows[target]["symbol"], "retry specialization")
            elif target == READ:
                require(("Shell6output" if base == FIND else "5bound4read") in symbol, "read symbol")
            else:
                require("curl..Temporary" in symbol and "6remove" in symbol, "remove symbol")
        report.append(dict(caller=hex(base), pc=hex(pc), bytes=call.bytes.hex(),
                           slot=hex(slot) if slot else None, target=hex(target)))

    modes = {}
    for base, pc, offset in [(FIND, 0x1501FD1, 0xB8), (ONCE, 0x1535F31, 0x18),
                             (RETRY_READ, 0x1561C35, 0x40), (RETRY_READ, 0x1561D95, 0x40)]:
        ins = next(x for x in md.disasm(image.body(base, PLAN[base][0]), base) if x.address == pc)
        require(ins.mnemonic == "mov" and ins.op_str == f"byte ptr [rsp + {offset:#x}], 2", "command mode")
        modes[hex(pc)] = ins.bytes.hex()

    age = 0x1567C10
    ins = {x.address: x for x in md.disasm(image.body(age, image.frame(age)["range"]), age)}
    load = ins[0x1567C93]
    require(load.op_str.startswith("r13, qword ptr [rip") and load.address+load.size+load.disp == 0x64E0A50,
            "age load")
    calls = [hex(x.address) for x in ins.values() if x.mnemonic == "call" and x.op_str == "r13"]
    require(calls == ["0x1567e68", "0x1568064"] and
            [x.address for x in ins.values() if cs.x86.X86_REG_R13 in x.regs_access()[1]] ==
            [load.address, 0x15681BD], "age register")
    return dict(calls=report, mode_writes=modes, age_load=load.bytes.hex(), age_indirect=calls)


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    ledger = shared["check"](doc["rows"], image, {a: v[0] for a, v in PLAN.items()})
    rows = {r["start"]: r for r in doc["rows"]}
    md = lib["decoder"]()
    report = edges(md, image, rows)
    report["placed"] = {}
    for a, row in rows.items():
        _, model, marker, _ = PLAN[a]
        require(row["packet"] == HERE.name and row["model"] == model and marker in row["symbol"], "model")
        require(row["fde_bytes"] == 16+len(bytes.fromhex(row["frame"]["cfa"])), "source FDE size")
        report["placed"][hex(a)] = place(md, image, row)
    require(sum(len(r["relocations"]) for r in rows.values()) == 150, "field count")
    require([r["start"] for r in doc["controls"]] == list(CONTROLS), "control set")
    for ctrl in doc["controls"]:
        a = ctrl["start"]
        row = rows[a]
        require(ctrl["model"] == CONTROLS[a] and ctrl["packet"] == HERE.name and
                ctrl["fde_bytes"] == row["fde_bytes"]+4, "control identity")
        require(all(ctrl[k] == row[k] for k in ("body", "relocations", "addends")), "control body")
        frame = shared["decode"](ctrl["frame"])
        linked = image.frame(a)
        require(ctrl["record"] == shared["ledger"].frame_digest(frame), "control digest")
        require(uc.differences(frame, linked) == ["cfa"] and frame["cfa"] == linked["cfa"]+bytes(4),
                "control padding")
    return ledger, report


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing requires compiler objects")
    image = uc.load_target()
    doc = rebuild(args.objects) if args.objects else json.loads((HERE/"records.json").read_bytes())
    ledger, report = compare(doc, image)
    for name, data in [("records.json", json.dumps(doc, indent=2)+"\n"),
                       ("placements.json", json.dumps(report, indent=2)+"\n"), ("results.tsv", ledger)]:
        if args.write:
            (HERE/name).write_text(data)
        require((HERE/name).read_text() == data, name)
    print(uc.SHA256, "compiled objects" if args.objects else "saved records")
    print(ledger.rstrip())
    print(len(doc["rows"]), "exact records,", sum(v[0] for v in PLAN.values()), "placed bytes, 150 fields")
    print(len(report["calls"]), "call sites, mode 2 writes", *report["mode_writes"])
    print("Controls with four extra CFI zeros", *[hex(a) for a in CONTROLS])


if __name__ == "__main__":
    main()
