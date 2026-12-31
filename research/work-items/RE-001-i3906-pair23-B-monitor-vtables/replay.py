"""RE-001 #3906. Read the x86-64 ELF and a Linux Rust relocatable object as data."""
import argparse
import json
import struct
import sys
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

# Run from the repository root, with or without the build output directory.
sys.path.insert(0, str(Path("tools").resolve()))
from bole_rate115 import load_image
from byte_progress import compare, compare_data, digest, require

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
POLL, SPAWN, WRAP, INVOKE, CHECK = 0x15D5B00, 0x15B7A80, 0x15D6230, 0x15B91D0, 0x155FAE0
TASK, THREAD, ERROR = 0x64012E8, 0x6400510, 0x64005F0
# Data addresses, expected pointer addends and symbols in the independent probe.
TABLES = {
    TASK: ((0x15E04B0, POLL), ("monitor..production..periodic", "production8periodic28_")),
    THREAD: ((0x15BC390, INVOKE), ("lifecycle..spawn_unchecked", "FnOnce40call_once")),
    ERROR: ((0x15BE1A0, 0x5CA5610), ("io..error..Error", "ErrorNtNtCsgEmfK2I1SDS_4core3fmt5Debug3fmt")),
}
DEPS = Path("research/work-items/RE-001-node115-foundation-supervision")
INPUTS = [Path("src/node115-base/src") / n for n in ("production.rs", "scheduled.rs")]
INPUTS += [DEPS / n for n in ("Cargo.toml", "Cargo.lock", "tokio.rs")]
DECODER = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DECODER.detail = True


def extract(file):
    obj = ELFFile(file)
    require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "Linux ET_REL")
    rels = {}
    for sec in obj.iter_sections():
        if sec["sh_type"] != "SHT_RELA":
            continue
        symtab = obj.get_section(sec["sh_link"])
        rows = []
        for rel in sec.iter_relocations():
            sym = symtab.get_symbol(rel["r_info_sym"])
            name = sym.name or obj.get_section(sym["st_shndx"]).name
            rows.append(dict(offset=rel["r_offset"], kind=rel["r_info_type"],
                             addend=rel["r_addend"], symbol=name))
        rels[obj.get_section(sec["sh_info"]).name] = rows
    records = {}
    for va, (_, parts) in TABLES.items():
        section, = [s for s in obj.iter_sections()
                    if s.name.startswith(".data.rel.ro.") and s["sh_size"] == 32
                    and len(rels.get(s.name, [])) == 2
                    and all(part in row["symbol"] for part, row in zip(parts, rels[s.name]))]
        slots = rels[section.name]
        users = [(s, r["offset"]) for s, rows in rels.items() if s.startswith(".text.")
                 for r in rows if r["symbol"] == section.name and (r["kind"], r["addend"]) == (2, -4)]
        require(len(users) == 1, "probe table use")
        owner, offset = users[0]
        require(("periodic_task" if va == TASK else "production8periodic28_") in owner, "probe owner")
        entry = dict(section=section.name, table_hex=section.data().hex(), users=users,
                     owner_field=offset, slots=slots, methods=[])
        for i, slot in enumerate(slots):
            sym = slot["symbol"]
            code = obj.get_section_by_name(sym)
            if code is None:
                require(va == ERROR and i == 1, "unexpected unresolved method")
                entry["methods"].append(None)
                continue
            method = dict(size=code["sh_size"], sha256=digest(code.data()))
            if i == 0 and va != ERROR:
                method.update(body_hex=code.data().hex(), relocations=rels[sym])
            entry["methods"].append(method)
        records[hex(va)] = entry
    return records


def read(im, va, size):
    off = im.offset(va)
    require(im.offset(va + size - 1) == off + size - 1, "unmapped end")
    return im.blob[off:off + size]


def body(im, va):
    start, end = im.exact_fde(va)
    return read(im, start, end - start)


def disassemble(im, va):
    raw = body(im, va)
    insns = list(DECODER.disasm(raw, va))
    require(sum(i.size for i in insns) == len(raw), "truncated disassembly")
    return insns


def rip(insn):
    refs = [insn.address + insn.size + op.mem.disp for op in insn.operands
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP]
    return refs[0] if refs else None


def immediate(insn):
    op = insn.operands[0]
    return op.imm if op.type == X86_OP_IMM else None


def dynamic(im):
    entries = {}
    for name in (".rela.dyn", ".rela.plt"):
        sec = im.named[name]
        raw = read(im, sec["address"], sec["size"])
        for slot, info, addend in struct.iter_unpack("<QQq", raw):
            kind, sym = info & 0xffffffff, info >> 32
            if kind == 8:
                require(not sym, "RELATIVE with nonzero symbol")
                value = addend
            elif slot in (0x64DFE50, 0x64EE178):
                off = im.named[".dynsym"]["offset"] + 24 * sym
                start = im.named[".dynstr"]["offset"] + struct.unpack_from("<I", im.blob, off)[0]
                value = im.blob[start:im.blob.index(b"\0", start)].decode()
                require(addend == 0, "unexpected import addend")
            else:
                value = None
            require(slot not in entries, "duplicate dynamic slot")
            entries[slot] = (kind, value)
    require(entries[0x64DFE50] == (6, "pthread_detach") and
            entries[0x64EE178] == (7, "_Unwind_Resume"), "import identity")
    return entries


def xref(insn, dyn):
    ref = rip(insn)
    if insn.mnemonic in ("call", "jmp"):
        if ref is None:
            dest = immediate(insn)
            require(dest is not None, "unresolved register call")
            kind = "direct"
        else:
            typ, dest = dyn[ref]
            require(typ in (6, 8) and dest is not None, "indirect call")
            kind = "GOT"
    else:
        require(ref is not None and insn.mnemonic == "lea", "unknown data reference")
        dest, kind = ref, "data"
    row = dict(site=hex(insn.address), raw=insn.bytes.hex(), kind=kind,
               dest=hex(dest) if type(dest) is int else dest)
    if kind == "GOT":
        row["slot"] = hex(ref)
    return row


def poll_edges(im, dyn):
    insns = disassemble(im, POLL)
    out = [xref(i, dyn) for i in insns if i.mnemonic == "call" or rip(i) is not None]
    require(len(out) == 21, "poll edge count")
    require(read(im, 0x46925D, 22) == b"failed to spawn thread", "spawn diagnostic")
    require(im.location(0x6401270, im.relative()) == ("base/src/production.rs", 125, 61)
            and im.location(0x64004B8, im.relative()) ==
            ("library/std/src/thread/functions.rs", 131, 29), "panic descriptors")
    table_sites = [(WRAP, 0x15D6272, TASK), (WRAP, 0x15D62E0, TASK),
                   (WRAP, 0x15D6287, 0x15D6730), (WRAP, 0x15D62EA, 0x15DACD0),
                   (SPAWN, 0x15B7D51, THREAD), (INVOKE, 0x15B91FD, CHECK),
                   (CHECK, 0x155FB09, 0x5CBBC90), (CHECK, 0x155FB17, 0x15643A0)]
    chain = []
    for start, site, dest in table_sites:
        insn, = [i for i in disassemble(im, start) if i.address == site]
        edge = xref(insn, dyn)
        require(edge["dest"] == hex(dest), "table chain")
        chain.append(dict(fde=hex(start), **edge))
    insn, = DECODER.disasm(read(im, 0x63F0A50, 6), 0x63F0A50)
    require(insn.mnemonic == "jmp" and rip(insn) == 0x64EE178, "resume import stub")
    return dict(fde_end=hex(im.exact_fde(POLL)[1]), body_sha256=digest(body(im, POLL)),
                operands=out, chain=chain, resume_plt=insn.bytes.hex())


def compare_table(im, dyn, va, entry):
    slots = entry["slots"]
    require([(s["offset"], s["kind"], s["addend"]) for s in slots] ==
            [(0, 1, 0), (24, 1, 0)], "source absolute slots")
    targets, parts = TABLES[va]
    require(all(part in row["symbol"] for part, row in zip(parts, slots)), "source method order")
    rels = [dict(offset=s["offset"], width=8, kind=8, addend=target)
            for s, target in zip(slots, targets)]
    image = read(im, va, 32)
    result = compare_data(bytes.fromhex(entry["table_hex"]), image, rels, dyn, va)
    require(result["raw_equal"], "table bytes")
    methods = []
    for i, target in enumerate(targets):
        target_body = body(im, target)
        method = entry["methods"][i]
        row = dict(target=hex(target), target_size=len(target_body), target_sha256=digest(target_body))
        if method is None:
            row["status"] = "external"
        elif method["size"] != len(target_body):
            row["status"] = "extent-mismatch"
            row["source_size"] = method["size"]
        else:
            source = bytes.fromhex(method["body_hex"])
            require(method["sha256"] == digest(source), "source method digest")
            result_code = compare(source, target_body, method["relocations"])
            require(result_code["relocation_qualified"], "drop differs")
            row.update(status="compared", comparison=result_code)
            calls = {i.address + i.size - target - 4: i for i in disassemble(im, target)
                     if i.mnemonic in ("call", "jmp") and i.size in (5, 6)}
            row["operands"] = [xref(calls[r["offset"]], dyn) for r in method["relocations"]]
        methods.append(row)
    return dict(address=hex(va), offset=hex(im.offset(va)), target_hex=image.hex(),
                relocations=rels, comparison=result, methods=methods)


def registered(im, tables, poll):
    # Keep the proof bounded. No catalogue load or component-wide denominator.
    edges = poll["operands"] + poll["chain"]
    targets = {int(edge["dest"], 16) for edge in edges if edge["kind"] != "data"
               and edge["dest"].startswith("0x")} - {0x63F0A50}
    targets.update(int(row["fde"], 16) for row in poll["chain"])
    targets.update(dest for pair, _ in TABLES.values() for dest in pair if dest != POLL)
    targets.add(0x15BF200)  # ChildSpawnHooks release reached by the thread drop.
    for table in tables:
        for method in table["methods"]:
            for op in method.get("operands", []):
                require(int(op["dest"], 16) in targets | {0x63F0A50}, "drop helper")

    index = json.loads(Path("research/byte-windows.json").read_bytes())
    pinned = index["evidence_sha256"]

    def checked(path):
        data = Path(path).read_bytes()
        require(digest(data) == pinned[path], "source file drift")
        return data

    rows = {}
    for shard in [None] + index["shards"]:
        if shard and Path(shard).stem not in {
                "dep-rust-alloc-01", "dep-rust-core-01", "dep-rust-core-02", "dep-rust-std",
                "dep-vendored-crates-01", "fp-foundation"}:
            continue
        registry = json.loads(Path(shard).read_bytes()) if shard else index
        for w in registry["windows"]:
            va = w["start"]
            if va not in targets:
                continue
            require(va not in rows and w["target"] == "node115", "duplicate or foreign window")
            code = body(im, va)
            require(w["end"] == va + len(code) and digest(code) == w["target_body_sha256"],
                    "wrong target interval")
            info = w["source"]
            raw = checked(info["path"])
            if info["encoding"] == "hex":
                raw = bytes.fromhex(raw.decode())
            else:
                require(info["encoding"] == "binary", "unknown source format")
            start = info.get("offset", 0)
            src = raw[start:start + info.get("length", len(code))]
            require(digest(src) == info["body_sha256"], "source excerpt drift")
            relocations = []
            if ref := w.get("relocations"):
                relocations = json.loads(checked(ref["path"]))
                for key in ref["pointer"]:
                    relocations = relocations[key]
            result = compare(src, code, relocations)
            require(result["relocation_qualified"], "registered operand target mismatch")
            rows[va] = dict(window=w["id"], target=hex(va), source=info, component=w["component"],
                            dependency=w.get("dependency"), target_sha256=digest(code),
                            relocation_ref=w.get("relocations"), comparison=result)
    require(set(rows) == targets, f"unresolved windows {targets - set(rows)}")
    return [rows[v] for v in sorted(rows)]


def controls(im, dyn, entries):
    from copy import deepcopy

    def reject(va, entry, changes):
        try:
            compare_table(im, {**dyn, **changes} if changes else dyn, va, entry)
        except ValueError:
            return 1
        raise ValueError("accepted table mutation")

    n = 0
    for va in TABLES:
        entry = entries[hex(va)]
        for offset in (0, 24):
            kind, addr = dyn[va + offset]
            n += reject(va, entry, {va + offset: (kind, addr + 1)})
        n += reject(va, entry, {va + 8: (8, POLL)})
        changed = deepcopy(entry)
        changed["slots"].reverse()
        n += reject(va, changed, {})
        for offset in (0, 8, 16, 24):
            changed = deepcopy(entry)
            data = bytearray.fromhex(changed["table_hex"])
            data[offset] ^= 1
            changed["table_hex"] = data.hex()
            n += reject(va, changed, {})
        if va != ERROR:
            changed = deepcopy(entry)
            method = changed["methods"][0]
            data = bytearray.fromhex(method["body_hex"])
            data[0] ^= 1
            method.update(sha256=digest(data), body_hex=data.hex())
            n += reject(va, changed, {})
    return n


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, help="build.sh output")
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    evidence = HERE / "records.json"
    if args.directory:
        a, b = (args.directory / d / "monitor.o" for d in ("a", "b"))
        require(a.read_bytes() == b.read_bytes(), "non-reproducible object")
        with a.open("rb") as file:
            entries = extract(file)
    else:
        require(not args.record, "recording requires a build")
        entries = json.loads(evidence.read_bytes())["probe"]
    im = load_image(expected=SHA)
    dyn = dynamic(im)
    tables = [compare_table(im, dyn, va, entries[hex(va)]) for va in TABLES]
    poll = poll_edges(im, dyn)
    windows = registered(im, tables, poll)
    n = controls(im, dyn, entries)
    records = dict(target_sha256=SHA, inputs={str(p): digest(p.read_bytes()) for p in INPUTS},
                   driver_sha256=digest((HERE / "probe.rs").read_bytes()), probe=entries,
                   tables=tables, poll=poll, registered=windows, corruptions_rejected=n)
    raw = json.dumps(records, indent=2) + "\n"
    if args.record:
        evidence.write_text(raw)
    else:
        require(raw == evidence.read_text(), "evidence drift")
    print("RE-001 #3906 Linux x86-64 #115", SHA, flush=True)
    print("Raw-equal tables", len(tables), "bytes", sum(t["comparison"]["bytes"] for t in tables), flush=True)
    for row in tables:
        for m in row["methods"]:
            print(m["target"], m["status"], "target", m["target_size"],
                  "source", m.get("source_size", m.get("comparison", {}).get("bytes", "external")), flush=True)
    print("Poll outgoing operands", len(poll["operands"]), "selected chain edges", len(poll["chain"]), flush=True)
    for dep in (False, True):
        results = [w["comparison"] for w in windows if bool(w["dependency"]) == dep]
        print("Dependency" if dep else "First-party", "rechecks", len(results), "raw",
              sum(r["raw_equal"] for r in results), "qualified", sum(r["relocation_qualified"] for r in results),
              "bytes", sum(r["bytes"] for r in results), flush=True)
    print("Corruptions rejected", n, flush=True)


if __name__ == "__main__":
    main()
