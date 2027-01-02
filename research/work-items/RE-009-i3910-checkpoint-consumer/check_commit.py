"""RE-009 #3910. Verify an EVM commit caller, its ABI and two decoded traces offline."""
import argparse
import bisect
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items").resolve()
sys.path.insert(0, str(WORK / "RE-009-node115-abci-checkpoint-execution"))
from verify import Target, SHA, compare, operands, require, sha

import events
import unwind_compare_115 as unwind

START, END = 0x38c3240, 0x38c3a91
ENTRY = 0x1000000  # Synthetic placement solely for interpreting the independent object.
ROLE = dict(sdallocx=0x64df4a0, memmove=0x64df568, memcpy=0x64df508, commit_account=0x64e9530,
            empty_hi=0x452020, empty_lo=0x4537f0, state=0x64f01d8, remove_account=0x3c27ba0,
            remove_batch=0x3c27d10, drop_slow=0x64e4fa8, remove_slot=0x3c27a20, update=0x3c287d0,
            mode=0x64f01c0, vtable=0x63fe250, location=0x63fe278, once=0x64df9f0, drop_tuple=0x3dddbf0,
            drop_table=0x3ec3f80, drop_box=0x38ebf50, panic_in_cleanup=0x64df4c0, drop_inner=0x3ec4260,
            drop_outer=0x3ec4180, resume=0x63f0a50)
GOT = dict(sdallocx=0x635de30, commit_account=0x38c2a40, drop_slow=0x5bde820, once=0x5c87d50,
           panic_in_cleanup=0x1680cab)
LIBC = ("memcpy", "memmove")
DATA = ("empty_lo", "empty_hi", "state", "mode", "vtable", "location")
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--lib", "--release",
         "--target", "x86_64-unknown-linux-gnu", "-q"]


def fields(t, address, raw=None):
    body = t.body(address) if raw is None else raw
    ins = t.disassemble(address, body)
    return ins, operands(ins, address, address + len(body))


def xrefs(t):
    # Scan .text for direct rel32 and FF /2,/4 RIP-relative transfers. Validate
    # candidates at decoded instruction boundaries of their actual containing FDE.
    sec = t.section(START)
    base = sec["address"]
    text = t.read(base, sec["size"])
    starts = sorted(t.fdes)
    found = []
    for match in re.finditer(rb"[\xe8\xe9]|\xff[\x15\x25]", text):
        pos = match.end()
        if pos + 4 > len(text):
            continue
        dest = base + pos + 4 + struct.unpack_from("<i", text, pos)[0]
        if dest != (START if len(match[0]) == 1 else 0x64e9538):
            continue
        site = base + match.start()
        caller = starts[bisect.bisect_right(starts, site) - 1]
        if site < t.fdes[caller]["end"]:
            for inst, target in fields(t, caller)[1].values():
                if (inst.address, target) == (site, dest):
                    found.append((caller, site, dest))
    require(found == [(0x433e7a0, 0x43430d8, 0x64e9538)], "incoming transfers")

    for va, got in [(START, 0x64e9538), (0x433e7a0, 0x64e6e38), (0x38c2a40, 0x64e9530)]:
        require([p for p, a in t.relative.items() if a == va] == [got], "RELATIVE inbound")
    for caller, site, slot in found + [(0x29a6b90, 0x29a7bb2, 0x64e6e38),
                                       (0x5601e50, 0x5602f4a, 0x64e6e38),
                                       (0x5605ee0, 0x5606fa2, 0x64e6e38),
                                       (START, 0x38c33ed, 0x64e9530)]:
        i, dest = fields(t, caller)[1][site + 2 - caller]
        require(i.mnemonic == "call" and i.address == site and dest == slot, "caller")
        print("caller", hex(caller), "site", hex(site), i.bytes.hex(), hex(dest), "->", hex(t.relative[dest]))
    call = fields(t, 0x433e7a0)[1]
    for site, ptr, file, line, column in [
            (0x433fb0d, 0x6485d40, "pre_execution.rs", 296, 13),
            (0x4342308, 0x6485da0, "post_execution.rs", 90, 24)]:
        require(any(i.address == site and d == ptr for i, d in call.values()), "Location address")
        length, ln, col = struct.unpack("<QII", t.read(ptr + 8, 16))
        name = "z_vendor/revm-handler/src/" + file
        require(t.read(t.relative[ptr], length).endswith(name.encode()) and
                (ln, col) == (line, column), "Location")
        print(hex(site), "Location", name, ln, col)
    found = []
    for i, d in fields(t, GOT["commit_account"])[1].values():
        if i.mnemonic == "call" and d in (0x3d5e960, 0x3c28a90, 0x3c28d80, 0x3c27ba0, 0x3c27d10):
            found.append((i.address, d))
            print("account helper call", hex(i.address), "->", hex(d), "FDE", len(t.body(d)))

    require(found == [(0x38c2bfd, 0x3d5e960), (0x38c2c57, 0x3c28a90), (0x38c2cfb, 0x3c28d80),
                      (0x38c2d1b, 0x3c27ba0), (0x38c2d49, 0x3c27d10)], "account helper edges")


def prior(t):
    for lane, file in [("erase", "objects.bin"), ("update", "body.bin")]:
        path = WORK / ("RE-009-i3923-abci-lthash-" + lane)
        records = json.loads((path / "records.json").read_bytes())
        require(records["node115_sha256"] == SHA, "prior target")
        rows = records["records"][:3] if lane == "erase" else [records["record"]]
        for row in rows:
            base = row["start"]
            body = t.body(base)
            src = row.get("source_offset", 0)
            rebuilt = (path / file).read_bytes()[src:src + len(body)]
            require(sha(body) == row["target_sha256"] and
                    sha(rebuilt) == row.get("source_body_sha256", row.get("source_sha256")), "prior digest")
            result = compare(rebuilt, body, row["relocations"])
            require(result["relocation_qualified"] and base in ROLE.values(), "prior body")
            edges = fields(t, base)[1]
            for r in row["relocations"]:
                ins, dest = edges[r["offset"]]
                require((ins.address, dest) == (r["site"], r["destination"]), "prior callee field")
            print("rechecked helper", hex(base), "raw", result["raw_equal_bytes"], "/", len(body),
                  "outside fields", result["non_relocation_bytes"])


def native(t):
    require(t.fdes[START]["end"] == END, "FDE extent")
    body = t.body(START)
    ins, refs = fields(t, START)
    require(len(ins) == 428 and len(refs) == 35, "decode counts")
    print("FDE", hex(START), hex(END), len(body), "bytes", len(ins), "instructions", sha(body))
    xrefs(t)
    prior(t)
    for role, va in GOT.items():
        require(t.relative[ROLE[role]] == va and len(t.body(va)) > 0, role)
    # Decode dynamic import names independently of the probe's relocation spellings.
    elf = ELFFile(BytesIO(t.data))
    syms = elf.get_section_by_name(".dynsym")
    plt = t.read(ROLE["resume"], 6)
    jump = ROLE["resume"] + 6 + struct.unpack("<i", plt[2:])[0]
    for kind, sec, names in [(6, ".rela.dyn", {ROLE[k]: k for k in LIBC}),
                             (7, ".rela.plt", {jump: "_Unwind_Resume"})]:
        dyn = elf.get_section_by_name(sec)
        slots = {addr: syms.get_symbol(info >> 32).name
                 for addr, info, _ in struct.iter_unpack("<QQq", dyn.data())
                 if info & 0xffffffff == kind and addr in names}
        require(slots == names and plt[:2] == b"\xff\x25", "dynamic imports")
    require(t.read(ROLE["empty_lo"], 16) + t.read(ROLE["empty_hi"], 16) == events.EMPTY, "empty hash")
    expected_data = {0x64f01c0: 0x1568de0, 0x63fe268: 0x1568980, 0x63fe270: 0x155fd80, 0x63fe278: 0x44e31f}
    for slot, value in expected_data.items():
        require(t.relative[slot] == value, "static target")
        print("static RELATIVE", hex(slot), "->", hex(value))
    reverse = {v: k for k, v in ROLE.items()}
    bindings = []
    for off, (i, addr) in refs.items():
        role = reverse[addr]
        require((role in DATA) == (i.mnemonic != "call"), "unexpected form")
        value = GOT.get(role, role if role in LIBC else t.relative.get(addr, addr))
        if role not in (*DATA, *LIBC, "resume"):
            require(len(t.body(value)) > 0, "callee FDE")
        print(hex(i.address), i.mnemonic, role, hex(addr), "->", hex(value) if isinstance(value, int) else value)
        bindings.append(dict(offset=off, site=i.address, role=role, address=addr, resolved=value))
        changed = bytearray(body)
        changed[off] ^= 1
        require(fields(t, START, changed)[1][off][1] != addr, "destination corruption")
    require(set(r["role"] for r in bindings) == set(ROLE), "role coverage")
    indirect = {**GOT, "memcpy": 0x7000010, "memmove": 0x7000020}
    return events.Section(START, body, ROLE, indirect), ins, bindings


def build(path):
    allocator = (WORK / "RE-009-node115-abci-root-node-drop/probe.rs").read_bytes()
    require(sha(allocator) == "1f89570c96e810ab096f600c49af190b0b4c952a4493f1c488efc58a0d656d38",
            "allocator provenance")
    (path / "alloc.rs").write_bytes(allocator.split(b"use std::io::")[0])
    for file in ("Cargo.lock", "Cargo.toml", "src.rs"):
        (path / file).write_bytes((HERE / file).read_bytes())
    env = dict(os.environ, CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(path / "target"))
    subprocess.run(CARGO, cwd=path, env=env, check=True)
    archive = path / "target/x86_64-unknown-linux-gnu/release/libcheckpoint_consumer.rlib"
    members = subprocess.check_output(["ar", "t", archive], text=True).splitlines()
    hits = []
    for name in members:
        if name.endswith(".o"):
            obj = subprocess.check_output(["ar", "p", archive, name])
            if ELFFile(BytesIO(obj)).get_section_by_name(".text.commit"):
                hits.append(obj)
    obj, = hits
    return obj


def relocations(elf, name):
    syms = elf.get_section_by_name(".symtab")
    table = elf.get_section_by_name(".rela" + name)
    require(elf.get_section(table["sh_info"]).name == name, "relocation target")
    for rel in table.iter_relocations():
        sym = syms.get_symbol(rel["r_info_sym"])
        yield rel["r_offset"], rel["r_info_type"], rel["r_addend"], sym


def identify(t, elf, sym, add, iterators):
    section = elf.get_section(sym["st_shndx"]) if isinstance(sym["st_shndx"], int) else None
    name = sym.name or section.name
    if name.startswith(".LCPI"):
        off = sym["st_value"]
        value = section.data()[off:off + 16]
        role, = [role for role in ("empty_lo", "empty_hi") if t.read(ROLE[role], 16) == value]
        return role
    if "4MODE" in name or name.startswith(".data.rel.ro."):
        role = "mode" if "4MODE" in name else {40: "vtable", 24: "location"}[section.data_size]
        data = section.data()
        require(data == t.read(ROLE[role], len(data)), "static bytes")
        refs = list(relocations(elf, section.name))
        shape = {"mode": {0: "call_once"}, "vtable": {24: "vtable.shim", 32: "call_once_force"},
                 "location": {0: ".rodata"}}[role]
        for off, kind, delta, ref in refs:
            sec = elf.get_section(ref["st_shndx"])
            require(kind == 1 and shape[off] in (ref.name or sec.name), "nested object data")
            if role == "location":
                n, line, col = struct.unpack("<QII", data[8:])
                pos = ref["st_value"] + delta
                require(sec.data()[pos:pos + n] == t.read(t.relative[ROLE[role]], n)
                        and (line, col) == (219, 20), "Once Location")
        require(set(shape) == {r[0] for r in refs}, "nested reference coverage")
        return "state" if role == "mode" and add == 20 else role
    if "RawIntoIter" in name:
        # Distinguish these two unwind-only monomorphizations by landing-pad order.
        iterators.append(name)
        return ("drop_inner", "drop_outer")[len(iterators) - 1]
    symbols = {"_Unwind_Resume": "resume", "9drop_slow": "drop_slow", "Once4call": "once",
               "RawTable": "drop_table", "revm_state..Account$RP$": "drop_tuple", "AccountInfo": "drop_box"}
    for part, role in symbols.items():
        if part in name:
            return role
    return next(k for k in (*GOT, *LIBC, "remove_account", "remove_batch", "update", "remove_slot")
                if k in name)


def compiler(t, obj):
    elf = ELFFile(BytesIO(obj))
    symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name("commit")
    sec = elf.get_section(symbol["st_shndx"])
    body = sec.data()
    require(symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"] == 0
            and symbol["st_size"] == len(body) and sec.name == ".text.commit", "complete object section")
    frame = unwind.Object(obj).frame(symbol["st_shndx"], 0)
    require(frame["range"] == len(body), "object FDE")
    linked = bytearray(body)
    refs, iterators = [], []
    # Independent synthetic positions for the interpreter. Preserve original
    # compiler bytes for the raw comparison and never import captured code.
    places = {role: 0x2000000 + 64 * i for i, role in enumerate(ROLE)}
    places["state"] = places["mode"] + 24
    indirect = {role: 0x3000000 + 16 * i for i, role in enumerate((*GOT, *LIBC))}
    for off, kind, add, sym in relocations(elf, sec.name):
        role = identify(t, elf, sym, add, iterators)
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        expected = 9 if role in indirect else 2 if role in DATA else 4
        require(kind == expected and add == (20 if role == "state" else -4), "object field shape")
        require(body[off:off + 4] == bytes(4), "nonblank displacement")
        refs.append(dict(offset=off, kind=kind, addend=add, role=role, symbol=name))
        base = places["mode"] if role == "state" else places[role]
        struct.pack_into("<i", linked, off, base + add - ENTRY - off)
    ins, decoded = fields(t, ENTRY, linked)
    require(set(decoded) == {r["offset"] for r in refs}, "unbound compiler field")
    for r in refs:
        i, dest = decoded[r["offset"]]
        require(dest == places[r["role"]], "compiler destination")
        r["site_offset"] = i.address - ENTRY
    require(len(set(iterators)) == 2, "iterator cleanups")
    return body, events.Section(ENTRY, bytes(linked), places, indirect), ins, refs, frame


def listing(instructions, base=0):
    lines = [f"{i.address - base:08x}  {i.bytes.hex():<30} {i.mnemonic} {i.op_str}".rstrip()
             for i in instructions]
    return ("\n".join(lines) + "\n").encode()


def frame_check(frame, instructions, base):
    offsets = {i.address - base for i in instructions}
    require(frame["personality"] == "rust_eh_personality", "personality")
    for start, length, landing, _ in frame["sites"]:
        require(start in offsets and start + length <= frame["range"] and
                (start + length == frame["range"] or start + length in offsets)
                and landing in offsets, "LSDA boundaries")
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def verify(t, obj):
    target, native_insns, bindings = native(t)
    source, probe, compiler_insns, reloc, source_frame = compiler(t, obj)
    target_frame = unwind.Image(t.data, unwind.TARGET_NAMES).frame(START)
    changes = unwind.differences(source_frame, target_frame)
    print("unwind differences", changes, "LSDA entries", len(target_frame["sites"]), len(source_frame["sites"]))
    original = frame_check(target_frame, native_insns, START)
    rebuilt = frame_check(source_frame, compiler_insns, ENTRY)
    require(target_frame["cie"] == source_frame["cie"], "CIE")
    print("compiler", len(source), "bytes", len(compiler_insns), "instructions", sha(source))
    different = [i for i, (a, b) in enumerate(zip(target.blob, source)) if a != b]
    same = min(len(target.blob), len(source)) - len(different)
    print("raw equal positions", same, "out of", min(len(target.blob), len(source)),
          "compiler length delta", len(source) - len(target.blob))
    try:
        compare(source, target.blob, reloc)
    except ValueError as e:
        require("Unequal/empty comparison extent" in str(e), "unexpected comparison failure")
        print("No common byte mask or registration. Extents differ.")
    else:
        raise ValueError("reassess shared relocation mask and eligibility")
    # The two divergent sites represent compiler tail merging in cleanup.
    # Keep both target sites visible in all comparisons.
    def simple(rows):
        return [r["role"] for r in rows]

    difference = Counter(simple(bindings)) - Counter(simple(reloc))
    print("target-only references", dict(difference))
    omit = {0x38c38c2, 0x38c39fd}
    require(simple([r for r in bindings if r["site"] not in omit]) == simple(reloc),
            "external role order")
    visited = events.check(target, probe, target_frame, source_frame)
    events.mutations(target)
    deferred = [[i.address - base for i in instructions if i.address not in sites]
                for instructions, base, sites in [(native_insns, START, visited[0]), (compiler_insns, ENTRY, visited[1])]]
    for code, seen in zip((native_insns, compiler_insns), visited):
        require(all(i.mnemonic == "nop" for i in code if i.address not in seen),
                "unvisited non-padding instruction")
        boundaries = {i.address for i in code}
        require(all(i.operands[0].imm in boundaries for i in code if i.mnemonic.startswith("j")),
                "non-local branch")
    print("unvisited instructions (all nop)", *map(len, deferred))
    result = dict(node115_sha256=SHA, cargo=CARGO, object_sha256=sha(obj),
                  inputs={f: sha((HERE / f).read_bytes()) for f in ("Cargo.toml", "Cargo.lock", "src.rs")},
                  original=dict(start=START, end=END, body_sha256=sha(target.blob), fde=t.fdes[START],
                                frame=original, external=bindings, unvisited_offsets=deferred[0]),
                  compiler=dict(symbol="commit", length=len(source), body_sha256=sha(source),
                                frame=rebuilt, relocations=reloc, unvisited_offsets=deferred[1]),
                  comparison=dict(raw_equal_positions=same, differing_positions=different,
                                  signed_size_delta=len(source)-len(target.blob), shared_mask=None,
                                  relocation_qualified=False, unwind_differences=changes))
    return {"body.bin": source, "records.json": (json.dumps(result, indent=2) + "\n").encode(),
            "target.asm": listing(native_insns), "compiler.asm": listing(t.disassemble(0, source))}


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--record", action="store_true", help="write local packet records")
    args = parser.parse_args()
    require(SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "target pin")
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    import capstone
    import elftools
    print("Python", sys.version.split()[0], "Capstone", capstone.__version__, "pyelftools", elftools.__version__)
    for command in ("rustc", "cargo"):
        version = subprocess.check_output([command, "+1.95.0", "--version"], text=True).strip()
        require(version.startswith(command + " 1.95.0 "), "toolchain pin")
        print(version)
    print("CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0", " ".join(CARGO))
    t = Target()
    with TemporaryDirectory() as first, TemporaryDirectory() as second:
        obj = build(Path(first))
        require(obj == build(Path(second)), "different objects")
    print("identical commit objects from two clean builds", sha(obj))
    for name, data in verify(t, obj).items():
        print(name, len(data), sha(data))
        path = HERE / name
        if args.record:
            path.write_bytes(data)
        else:
            require(data == path.read_bytes(), name + " drift")


if __name__ == "__main__":
    main()
