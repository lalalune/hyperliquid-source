"""RE-009 #3923. Static node #115 ABCI action status, all three specializations."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
import unwind_compare_115 as uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
SHARD = ROOT / "research/byte-windows/abci-action-status.json"
HARNESS = HERE.parent / "RE-010-node115-wrapped-action-caller/harness"
BUILD = ROOT / "work" / HERE.name
SOURCE = "l1/src/abci/state.rs"
RUSTC = ["rustc", "+1.95.0", "--edition=2021", "-Coverflow-checks=yes", "-Cllvm-args=-threads=1"]
OBJECT = ["--crate-type=cdylib", "--crate-name=probe", "--emit=obj", "-Copt-level=3",
          "-Ccodegen-units=4", "-Clto=thin"]
TEST = ["--test", "--crate-name=status", "-Copt-level=2", "-Ccodegen-units=1", "-o", "status_tests"]

# Keep rustc roots() argument order independent of section order and symbol hashes.
COMPACT, EXPANDED, SLOW = 0x54848e0, 0x54851a0, 0x22ec9b0
ROOTS = (COMPACT, EXPANDED, SLOW)
# extent, instruction count, direct caller FDE, calling instruction, wrapped action
SITES = {
    SLOW: (2108, 437, 0x2705280, 0x270549d, 0x2c69220),
    COMPACT: (2239, 455, 0x5867480, 0x5867742, 0x55f4d60),
    EXPANDED: (2239, 455, 0x5865d80, 0x5866042, 0x55f4760),
}
# Each entry is a GOT address with its R_X86_64_RELATIVE addend and compiler symbol.
GOT = {
    0x64e4f18: (0x3c3d240, "fallback"), 0x64e7ee8: (0x3be7e80, "lookup"),
    0x64e7ef0: (0x4228310, "preflight"), 0x64e4f20: (0x36c5a80, "weight"),
    0x64e4f28: (0x38d91b0, "message"), 0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df6a0: (0x1680c30, "13unwrap_failed"), 0x64df4c0: (0x1680cab, "16panic_in_cleanup"),
}
MEMCMP, RESUME = 0x64dfb50, 0x63f0a50
# Unwrap literal, Debug vtable, panic Location, error drop glue, reply drop glue.
DIAGNOSTICS = {
    False: (0x5eaea9, 0x642d708, 0x642d310, 0x2308120, 0x22f99b0),
    True: (0x92a732, 0x64aae40, 0x64aa208, 0x5630000, 0x5620aa0),
}
ERROR = "drop_in_place$LT$probe..ActionError$GT$"
REPLY = "drop_in_place$LT$core..result..Result$LT$probe..Success$C$probe..ActionError$GT$"
LITERAL = b"called `Result::unwrap()` on an `Err` value"
LOCATION = struct.pack("<QQII", 0, len(SOURCE), 460, 78)
VTABLE = struct.pack("<4Q", 0, 112, 16, 0)
# These are source changes for comparison only. Each keeps one complete object function.
NEGATIVES = (
    (COMPACT, "Unknown = 0x36", "Unknown = 0x37"),
    (EXPANDED, "d < x.clock.millis()", "d <= x.clock.millis()"),
    (SLOW, "saturating_mul(5)", "saturating_mul(4)"),
    (COMPACT, "reply.is_err()", "reply.is_ok()"),
    (EXPANDED, "x.allowed.contains(&descriptor.0)", "x.allowed.contains(&inline.0)"),
    (SLOW, "x.prior(inline, owner, envelope.nonce)?;", "x.prior(owner, inline, envelope.nonce)?;"),
)


def spec(va):
    """Expected kind, symbol fragment and linked operand for every compiler relocation."""
    fast = va != SLOW
    literal, table, loc, drop, reply = DIAGNOSTICS[fast]
    h, find, entry = ((0x4ef4560, 0x4eff000, 0x582c250) if fast
                      else (0x2b6e540, 0x26fe6d0, 0x26f6bd0))
    pair = [(4, "$4hash17h", h), (4, "4find17h", find)]
    insert = (4, "10or_default17h", entry)
    def got(addr):
        return 9, GOT[addr][1], addr
    prior = [got(0x64e7ee8), got(0x64e7ef0)] if fast else [(4, "5prior17h", 0x2c766e0)]
    return [*pair, (9, "memcmp", MEMCMP), got(0x64e4f18), *prior,
            got(0x64e4f20), *pair, got(0x64e4f20), *pair, insert,
            (4, "8dispatch17h" if fast else "5keyed17h", SITES[va][4]),
            got(0x64e4f28), got(0x64df4a0), insert,
            (2, ".rodata.", literal), (2, ".data.rel.ro.", table), (2, ".data.rel.ro.", loc),
            got(0x64df6a0), got(0x64df4a0), (4, ERROR, drop), (4, REPLY, reply),
            (4, "_Unwind_Resume", RESUME), got(0x64df4c0), got(0x64df4c0)]


def serial(value):
    return json.loads(json.dumps(value, default=bytes.hex))


def inputs():
    files = [HERE / "state.rs", HERE / "tests.rs"] + [
        HARNESS / name for name in ("Cargo.toml", "Cargo.lock", "probe/Cargo.toml",
                                    "probe/src/lib.rs", "eq_lib/Cargo.toml", "eq_lib/src/lib.rs")]
    return {str(f.relative_to(ROOT)): digest(f.read_bytes()) for f in files}


def dependencies():
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require("rustc 1.95.0 " in version and "LLVM version: 22.1.2" in version and
            "host: x86_64-unknown-linux-gnu" in version, "compiler version or architecture")
    print(version.rstrip(), flush=True)
    target = BUILD / "target"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j1",
                    "--manifest-path", HARNESS / "Cargo.toml", "--target-dir", target, "-p", "probe"],
                   check=True, cwd=ROOT)
    deps = target / "release/deps"
    flags = ["-L", f"dependency={deps}"]
    for name in ("indexmap", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        flags += ["--extern", f"{name}={lib}"]
    return flags


def relocation_name(elf, sym):
    off, _, sec, _, _ = elf.syms[sym]
    return elf.text(off) or elf.section_name(sec)


def local_data(elf, refs):
    """Read actual local data reached from the three PC32 fields and the nested RELAs."""
    items = []
    for _, (kind, sym, add) in sorted(refs.items()):
        if kind != 2:
            continue
        _, _, sec, start, _ = elf.syms[sym]
        require(start == 0 and add == -4, "local data offset")
        data = elf.section(sec)
        links = []
        for pos, (k, s, a) in sorted(elf.relocations(sec).items()):
            ref = relocation_name(elf, s)
            link = dict(offset=pos, kind=k, addend=a, symbol=ref)
            if len(items) == 2:
                _, _, section, origin, _ = elf.syms[s]
                off = origin + a
                length = struct.unpack_from("<Q", data, 8)[0]
                link["path"] = elf.section(section)[off:off+length].decode()
            links.append(link)
        items.append(dict(symbol=relocation_name(elf, sym), raw=data.hex(), links=links))
    return items


def compile_model(flags, source, tests=False):
    """Compile only the independent reconstruction. Inspect all three functions in one ET_REL."""
    with tempfile.TemporaryDirectory(dir=BUILD) as folder:
        base = Path(folder)
        file = base / SOURCE
        file.parent.mkdir(parents=True)
        file.write_text(source)
        if tests:
            file.with_name("tests.rs").write_bytes((HERE / "tests.rs").read_bytes())
            subprocess.run([*RUSTC, *TEST, *flags, SOURCE], check=True, cwd=base)
            subprocess.run(["./status_tests", "--test-threads=1"], check=True, cwd=base)
            return
        subprocess.run([*RUSTC, *OBJECT, *flags, SOURCE], check=True, cwd=base)
        elf, = [uw.Object(b) for path in base.glob("probe.probe.*.rcgu.o")
                if b".text.roots\0" in (b := path.read_bytes())]
        funcs = {name: (i, off, n) for names, i, off, n in elf.functions() for name in names}
        root, off, size = funcs["roots"]
        require(off == 0 and size == len(elf.section(root)), "compilation roots")
        names = [relocation_name(elf, s).removeprefix(".text.")
                 for _, (k, s, a) in sorted(elf.relocations(root).items())
                 if k == 2 and a == -4 and "7execute17h" in relocation_name(elf, s)]
        require(len(names) == len(set(names)) == 3, "distinct roots")
        models = {}
        for va, name in zip(ROOTS, names, strict=True):
            i, off, n = funcs[name]
            code = elf.section(i)
            require(elf.section_name(i) == ".text." + name and off == 0 and n == len(code), "FUNC extent")
            rels = elf.relocations(i)
            fields = [dict(offset=at, width=4, kind=k, addend=a)
                      for at, (k, _, a) in sorted(rels.items())]
            symbols = [relocation_name(elf, s) for _, (_, s, _) in sorted(rels.items())]
            frame = serial(elf.frame(i, off))
            table, = [j for j in range(len(elf.sh))
                      if elf.section_name(j) == ".gcc_except_table." + name]
            require(not elf.relocations(table), "unexpected LSDA relocations")
            frame["lsda_section"] = elf.section(table).hex()
            models[va] = code, dict(symbol=name, relocations=fields, symbols=symbols,
                                    data=local_data(elf, rels), frame=frame)
        return models


def load_node():
    data = NODE.read_bytes()
    require(digest(data) == SHA, "node #115 digest")
    return uw.Image(data)


def read(node, name, va, n):
    s = node.secs[name]
    start = va - s["address"]
    require(0 <= start and start + n <= s["size"], f"range outside {name}")
    at = s["offset"] + start
    return node.data[at:at+n]


def section(node, name):
    s = node.secs[name]
    return read(node, name, s["address"], s["size"])


def bindings(node):
    """Check external imports, the eight GOT slots, and target FDE index entries."""
    def imported(table, slot, kind):
        info, = [info for addr, info, add in struct.iter_unpack("<QQq", section(node, table))
                 if addr == slot and info & 0xffffffff == kind and add == 0]
        pos, = struct.unpack_from("<I", section(node, ".dynsym"), 24 * (info >> 32))
        return section(node, ".dynstr")[pos:].split(b"\0", 1)[0].decode()

    require(imported(".rela.dyn", MEMCMP, 6) == "memcmp", "memcmp GLOB_DAT")
    jmp = read(node, ".plt", RESUME, 6)
    slot = RESUME + 6 + int.from_bytes(jmp[2:], "little", signed=True)
    require(jmp[:2] == b"\xff\x25" and imported(".rela.plt", slot, 7) == "_Unwind_Resume",
            "unwind JUMP_SLOT")
    for addr, (va, name) in GOT.items():
        require(node.slots[addr] == hex(va) and va in node.fdes, "GOT " + name)
    hdr = section(node, ".eh_frame_hdr")
    base = node.secs[".eh_frame_hdr"]["address"]
    count, = struct.unpack_from("<I", hdr, 8)
    require(hdr[:4] == bytes([1, 0x1b, 3, 0x3b]), "FDE index encoding")
    entries = [(base+k, base+v) for k, v in struct.iter_unpack("<ii", hdr[12:12+8*count])
               if base+k in SITES]
    require(entries == [(va, node.fdes[va]["fde"]) for va in SITES], "FDE index")
    require(all(node.cies[node.fdes[va]["cie"]]["personality_slot"] == 0x64efa28
                for va in SITES) and node.slots[0x64efa28] == "0x5cad7b0", "CIE personality")
    return dict(memcmp_glob_dat=hex(MEMCMP), resume_plt=hex(RESUME), resume_jump_slot=hex(slot),
                relative={hex(k): hex(v) for k, (v, _) in GOT.items()})


def fde_body(node, va):
    n = node.fdes[va]["end"] - va
    return read(node, ".text", va, n)


def decode(va, code):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    insns = list(decoder.disasm(code, va))
    require(sum(i.size for i in insns) == len(code), "partial disassembly")
    return insns


def caller(node, va):
    _, _, parent, site, _ = SITES[va]
    data = fde_body(node, parent)
    insn, = [i for i in decode(parent, data) if i.address == site]
    require(insn.mnemonic == "call" and insn.operands[0].type == X86_OP_IMM
            and insn.operands[0].imm == va, "incoming call")
    return dict(start=parent, end=parent+len(data), sha256=digest(data), site=site, call=insn.bytes.hex())


def operands(va, code):
    """Decode external operands without consulting the object's RELA records."""
    insns = decode(va, code)
    require(len(insns) == SITES[va][1], "instruction count")
    fields, indirect = {}, []
    for i in insns:
        if i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_JUMP):
            arg = i.operands[0]
            if arg.type == X86_OP_IMM:
                if not va <= arg.imm < va + len(code):
                    require(i.mnemonic == "call" and i.imm_size == 4, "direct external operand")
                    fields[i.address + i.imm_offset - va] = (4, arg.imm)
            elif not (arg.type == X86_OP_MEM and arg.mem.base == X86_REG_RIP):
                indirect.append(i.op_str)
        for arg in i.operands:
            if arg.type == X86_OP_MEM and arg.mem.base == X86_REG_RIP:
                require(i.disp_size == 4 and i.mnemonic in ("lea", "mov", "call"), "RIP operand")
                fields[i.address + i.disp_offset - va] = (2 if i.mnemonic == "lea" else 9,
                                                        i.address + i.size + i.disp)
    require(indirect == ["rbp", "qword ptr [rbx + 0x20]"], "indirect calls")
    return fields


def place(va, code, model, decoded):
    require(len(code) == SITES[va][0], "object extent")
    fields, symbols, expected = model["relocations"], model["symbols"], spec(va)
    require(len(fields) == len(symbols) == len(expected) == len(decoded), "field count")
    placed, aliases = bytearray(code), {}
    for row, sym, (kind, token, dest), (off, native) in zip(
            fields, symbols, expected, decoded.items(), strict=True):
        require(native == (kind, dest), "native destination")
        require(row == dict(offset=off, width=4, kind=kind, addend=-4)
                and code[off:off+4] == bytes(4), "field metadata")
        if token in {"memcmp", "_Unwind_Resume", "fallback", "lookup", "preflight",
                     "message", "_rjem_sdallocx", "weight"}:
            require(sym == token, "exact symbol")
        else:
            require(token in sym, "symbol fragment")
        require(aliases.setdefault(dest, sym) == sym, "repeated destination aliases")
        struct.pack_into("<i", placed, off, dest - va - off - 4)
    return bytes(placed)


def compare_model(va, code, model, native, decoded):
    require(len(native) == SITES[va][0], "native extent")
    require(place(va, code, model, decoded) == native, "placed text")
    metrics = compare(code, native, model["relocations"])
    require(metrics["relocation_qualified"], "non-relocation difference")
    return metrics


def diagnostics(node, va, model):
    literal, table, loc, drop, _ = DIAGNOSTICS[va != SLOW]
    items = model["data"]
    data_symbols = [sym for sym, row in zip(model["symbols"], model["relocations"], strict=True)
                    if row["kind"] == 2]
    require([d["symbol"] for d in items] == data_symbols, "diagnostic object references")
    for item, addr, sec, expected in zip(items, (literal, table, loc),
                                         (".rodata", ".data.rel.ro", ".data.rel.ro"),
                                         (LITERAL, VTABLE, LOCATION), strict=True):
        require(bytes.fromhex(item["raw"]) == expected == read(node, sec, addr, len(expected)),
                "diagnostic data")
    require(items[0]["links"] == [], "literal relocation")
    destructor, debug = items[1]["links"]
    path, = items[2]["links"]
    for rec, off in [(destructor, 0), (debug, 24), (path, 0)]:
        require((rec["offset"], rec["kind"], rec["addend"]) == (off, 1, 0), "data RELA")
    require(destructor["symbol"].removeprefix(".text.") == next(
        s.removeprefix(".text.") for s in model["symbols"] if ERROR in s)
        and "ActionError$u20$as$u20$core..fmt..Debug$GT$3fmt" in debug["symbol"], "Debug vtable")
    require(node.slots[table] == hex(drop) and node.slots[table+24] == "0x46ef6d0"
            and table+8 not in node.slots and table+16 not in node.slots, "native vtable")
    path_va = int(node.slots[loc], 16)
    require(path["path"] == SOURCE and path["symbol"].startswith(".rodata")
            and read(node, ".rodata", path_va, len(SOURCE)) == SOURCE.encode(), "location source")
    return dict(literal=hex(literal), vtable=hex(table), drop=hex(drop), debug="0x46ef6d0",
                location=hex(loc), path=hex(path_va), panic=SOURCE + ":460:78")


def check_frame(model, native):
    require(model["range"] == native["range"], "unwind range")
    require(model["personality"] == "rust_eh_personality" and native["personality"] == "0x5cad7b0",
            "unwind personality")
    for field in ("cie", "lsda", "lsda_section", "types", "sites", "filters"):
        require(model[field] == native[field], "unwind " + field)
    a, b = bytes.fromhex(model["cfa"]), bytes.fromhex(native["cfa"])
    require(a == b and uw.program_end(a) == uw.program_end(b), "unwind CFI")
    require(model["lsda_section"] == model["lsda"] + "000000", "unwind LSDA padding")
    require(len(native["sites"]) == 8, "LSDA sites")
    return len(a)


def controls(flags, source):
    raw = bytearray()
    rows = []
    for va, old, new in NEGATIVES:
        require(source.count(old) == 1, "source control")
        changed = source.replace(old, new)
        code, meta = compile_model(flags, changed)[va]
        rows.append(dict(start=va, before=old, after=new, source_sha256=digest(changed.encode()),
                         offset=len(raw), length=len(code), sha256=digest(code),
                         relocations=meta["relocations"]))
        raw.extend(code)
    return bytes(raw), rows


def check_controls(node, raw, rows):
    source = (HERE / "state.rs").read_text()
    pos = 0
    for row, (va, old, new) in zip(rows, NEGATIVES, strict=True):
        end = pos + row["length"]
        code = raw[pos:end]
        require((va, old, new) == (row["start"], row["before"], row["after"])
                and row["source_sha256"] == digest(source.replace(old, new).encode())
                and row["offset"] == pos and end <= len(raw) and row["sha256"] == digest(code),
                "source control bytes")
        native = fde_body(node, va)
        if len(code) == len(native):
            diff = compare(code, native, row["relocations"])
            require(not diff["relocation_qualified"], "source mutation passed")
            row["comparison"] = diff
        else:
            row["comparison"] = dict(relocation_qualified=False, reason="unequal extent")
        pos = end
    require(len(raw) == pos, "control byte count")


def evidence(node, models, controls_blob, control_rows):
    context = bindings(node)
    targets, raw, windows = [], bytearray(), []
    path = str(HERE.relative_to(ROOT))
    evidence_path = path + "/records.json"
    for va, (length, count, *_) in SITES.items():
        code, model = models[va]
        native = fde_body(node, va)
        decoded = operands(va, native)
        result = compare_model(va, code, model, native, decoded)
        diag = diagnostics(node, va, model)
        frame = serial(node.frame(va))
        frame["lsda_section"] = read(node, ".gcc_except_table", frame["lsda_va"], 60).hex()
        cfi = check_frame(model["frame"], frame)
        links = []
        for off, (kind, addr) in decoded.items():
            dest = GOT[addr][0] if addr in GOT else addr
            item = dict(field=off, operand=hex(addr))
            if kind != 2 and addr not in (MEMCMP, RESUME):
                item.update(callee=hex(dest), callee_fde_sha256=digest(fde_body(node, dest)))
            links.append(item)
        # Check uniqueness among all indexed, equal-length text FDEs.
        peers = [k for k, fde in node.fdes.items() if fde["end"] - k == length]
        hits = [k for k in peers if compare(code, fde_body(node, k), model["relocations"])
                ["relocation_qualified"]]
        require(hits == [va], "equal-length candidate ambiguity")
        label = {SLOW: "compact out-of-line preflight", COMPACT: "compact inline preflight",
                 EXPANDED: "expanded inline preflight"}[va]
        windows.append(dict(
            id=f"node115-abci-action-status-{va:x}", target="node115", component="abci",
            label="ABCI action status, " + label,
            source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
            start=va, end=va+length, target_body_sha256=digest(native), evidence=evidence_path,
            boundary_basis="Complete indexed FDE and STT_FUNC, direct caller, operands, CFI and LSDA",
            source=dict(path=path + "/bodies.bin", encoding="binary", offset=len(raw), length=length,
                        body_sha256=digest(code)),
            relocations=dict(path=evidence_path, pointer=["records", len(targets), "relocations"])))
        targets.append(dict(start=va, end=va+length, label=label, instructions=count,
                            caller=caller(node, va), target_body_sha256=digest(native),
                            source_offset=len(raw), source_length=len(code), source_body_sha256=digest(code),
                            relocations=model["relocations"],
                            object={k: v for k, v in model.items() if k != "relocations"},
                            comparison=result, links=links, diagnostics=diag,
                            native_unwind=frame, cfi_tail_bytes=cfi,
                            equal_length_fdes=len(peers), qualified=[hex(n) for n in hits]))
        raw.extend(code)
        print(hex(va), "instructions", count, "raw", result["raw_equal_bytes"], "/", length,
              "equal outside RELA", result["non_relocation_bytes"], "fields", len(decoded),
              "placed", length, "FDE tail", cfi, "LSDA", len(frame["lsda_section"]) // 2,
              "equal-length FDEs", len(peers), "qualified", len(hits))
    check_controls(node, controls_blob, control_rows)
    print("Rejected", len(control_rows), "independent source controls",
          [r["length"] for r in control_rows])
    doc = dict(target_sha256=SHA, inputs=inputs(), rustc=[*RUSTC, *OBJECT, SOURCE],
               compiler="1.95.0 x86_64-unknown-linux-gnu LLVM 22.1.2", bindings=context,
               records=targets, controls=control_rows)
    return bytes(raw), doc, dict(schema_version=1, windows=windows)


def stored(doc, raw):
    models, pos = {}, 0
    for row in doc["records"]:
        n = row["source_length"]
        require(pos == row["source_offset"] and n > 0, "object byte offset")
        models[row["start"]] = raw[pos:pos+n], dict(row["object"], relocations=row["relocations"])
        pos += n
    require(pos == len(raw) and list(models) == list(SITES), "object byte count")
    return models


def stable(text):
    # rustc crate hashes can include dependency paths. Only compare the spelling
    # of disambiguators modulo renaming and keep all equality classes.
    names = {}
    def alias(m):
        return names.setdefault(m[0], f"@{len(names)}")
    return re.sub(r"17h[0-9a-f]{16}E|anon\.[0-9a-f]{32}|\.llvm\.[0-9]+", alias, text)


def verify(rebuild=False, write=False):
    print("node #115", SHA, flush=True)
    node = load_node()
    data, records, negatives = HERE / "bodies.bin", HERE / "records.json", HERE / "controls.bin"
    if rebuild or write:
        flags = dependencies()
        source = (HERE / "state.rs").read_text()
        models = compile_model(flags, source)
        require(models == compile_model(flags, source), "repeat build")
        print("Two independent object builds agree", flush=True)
        compile_model(flags, source, tests=True)
        blob, rows = controls(flags, source)
    else:
        saved = json.loads(records.read_bytes())
        models = stored(saved, data.read_bytes())
        blob, rows = negatives.read_bytes(), saved["controls"]
    raw, doc, shard = evidence(node, models, blob, rows)
    for file, content in [(data, raw), (negatives, blob),
                          (records, (json.dumps(doc, indent=2) + "\n").encode()),
                          (SHARD, (json.dumps(shard, separators=(",", ":")) + "\n").encode())]:
        if write:
            file.write_bytes(content)
        original = file.read_bytes()
        require(original == content or (file == records and rebuild and
                stable(original.decode()) == stable(content.decode())), file.name)
        print(file.name, digest(original))
    return doc


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--rebuild", action="store_true", help="build twice, run models and source controls")
    cli.add_argument("--write", action="store_true", help="regenerate after verifying all comparisons")
    opts = cli.parse_args()
    verify(opts.rebuild, opts.write)
