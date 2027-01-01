"""RE-007 #3916, Linux x86-64 #115. Resolve split operands outside both split bodies."""
import bisect
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, read_build, uw

HERE = Path("research/work-items/RE-007-risk-split-115")
OLD = HERE.parent / "RE-007-risk-spot-split"
SLOTS = HERE.parent / "RE-002-node115-thinlto-external-slots-link/bindings.json"
PARENTS = (0x3ceb880, 0x3cebeb0)
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
FLAGS = ["rustc", "+1.95.0", "--edition=2024", "-O", "-Coverflow-checks=yes",
         "--target=x86_64-unknown-linux-gnu", "-Clto=thin", "--crate-name=split", "--emit=obj"]
SYSROOT = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
REMAP = "--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
FRAME = ("range", "cie", "cfa", "personality", "lsda", "types", "sites", "filters")


def build(directory, lib, source, units=8):
    directory.mkdir()
    subprocess.run([*FLAGS, REMAP.format(sysroot=SYSROOT), f"-Ccodegen-units={units}", "--out-dir", directory,
                    source, "-Ldependency=" + str(lib.parent),
                    "--extern", "tikv_jemallocator=" + str(lib)], check=True)
    return read_build(directory, "split")


def root(funcs):
    name, = [n for n in funcs if "L1Map" in n and "9split_off17h" in n]
    return name


def child(funcs, sym, pos):
    field, = [r for r in funcs[sym][1] if r["offset"] == pos]
    name = field["symbol"].removeprefix(".text.")
    need(field["kind"] == 4 and name in funcs, ("direct object callee", name))
    return name


def stable(s):
    # A ThinLTO promotion suffix depends on the output directory. Resolve by
    # the complete name first and strip only for the portable evidence record.
    return re.sub(r"\.llvm\.\d+$", "", s)


def body(node, start):
    return node.body(start, node.fdes[start]["end"] - start)


def decode(node, start):
    raw = body(node, start)
    ins = {i.address: i for i in MD.disasm(raw, start)}
    need(sum(i.size for i in ins.values()) == len(raw), ("decode", hex(start)))
    return ins


def direct(i):
    need(i.mnemonic == "call" and i.bytes[0] == 0xe8 and i.size == 5, "direct call")
    return i.operands[0].imm


def rip(i):
    need(i.disp_size == 4 and any(o.type == cs.x86.X86_OP_MEM
         and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands), "RIP field")
    return i.address + i.size + i.disp


def expect(ins, at, text):
    i = ins[at]
    need(i.mnemonic + " " + i.op_str == text, (hex(at), i.op_str, text))


def external_slots(node):
    raw = SLOTS.read_bytes()
    need(elf.sha(raw) == "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c",
         "prior independent bindings")
    old = json.loads(raw)
    slots = {(k, s): v for k, s, v in old["bindings"]}
    data = ELFFile(io.BytesIO(node.data))
    dynamic = data.get_section_by_name(".dynsym")
    relative, imported = {}, {}
    for name in (".rela.dyn", ".rela.plt"):
        for pos, info, val in struct.iter_unpack("<QQq", data.get_section_by_name(name).data()):
            kind = info & 0xffffffff
            if info == 8:
                relative[pos] = val
            if kind in (6, 7):
                need(not val and pos not in imported, "dynamic import")
                imported[pos] = (kind, dynamic.get_symbol(info >> 32).name)
    resume = slots[4, "_Unwind_Resume"]
    p = data.get_section_by_name(".plt")
    i = next(MD.disasm(p.data()[resume-p["sh_addr"]:], resume))
    need(i.mnemonic == "jmp" and imported[rip(i)] == (7, "_Unwind_Resume"), "PLT")
    for name in ("memcpy", "memmove"):
        need(imported[slots[9, name]] == (6, name), name)
    for symbol, callee in old["allocator"].items():
        if symbol.startswith("_rjem_"):
            slot, = [k for k, v in relative.items() if v == callee
                     and node.secs[".got"]["address"] <= k <
                     node.secs[".got"]["address"] + node.secs[".got"]["size"]]
            need(slots.setdefault((9, symbol), slot) == slot, symbol)
    return slots, relative


def outside_refs(node, addresses):
    """Exclude both parents even from the byte search for rel32 calls/jumps."""
    starts = sorted(node.fdes)
    refs = {a: [] for a in addresses}
    text = node.secs[".text"]
    lo, hi = text["address"], text["address"] + text["size"]
    for begin, end in [(lo, PARENTS[0]), (node.fdes[PARENTS[1]]["end"], hi)]:
        buf = node.body(begin, end - begin)
        for m in re.finditer(rb"[\xe8\xe9]", buf[:-4]):
            site = begin + m.start()
            dest = site + 5 + struct.unpack_from("<i", buf, m.start()+1)[0]
            if dest not in refs:
                continue
            start = starts[bisect.bisect_right(starts, site)-1]
            if start in PARENTS or site >= node.fdes[start]["end"]:
                continue
            if any(p == site and op in ("call", "jmp")
                   for p, _, op, _ in MD.disasm_lite(body(node, start), start)):
                refs[dest].append(site)
    return refs


def instances(node, funcs, sym):
    """All whole FDE matches for this STT_FUNC with just its own RELAs omitted."""
    code, fields, _ = funcs[sym]
    fields = elf.strip(fields)
    return {va for va, f in node.fdes.items() if va not in PARENTS
            and f["end"] - va == len(code)
            and elf.bp.compare(code, body(node, va), fields)["relocation_qualified"]}


def contexts(node):
    drains = set()
    for start, call, dest, args, install in [
        (0x3bfa110, 0x3bfa13e, PARENTS[0],
         ["mov dword ptr [rsp + 0xc], esi", "lea rbx, [rdi + 0x4d0]",
          "lea rdi, [rsp + 0x10]", "lea r15, [rsp + 0xc]", "mov rsi, rbx", "mov rdx, r15"],
         0x3bfa1f3),
        (0x44732a0, 0x44732d1, PARENTS[0],
         ["mov dword ptr [rsp + 4], esi", "lea r14, [rdi + 0x2f8]", "lea rbx, [rsp + 8]",
          "lea rdx, [rsp + 4]", "mov rdi, rbx", "mov rsi, r14"], 0x4473383),
        (0x3674a40, 0x3674a60, PARENTS[1],
         ["mov rbx, rdi", "mov dword ptr [rsp + 0xc], esi",
          "lea rdi, [rsp + 0x10]", "lea rdx, [rsp + 0xc]", "mov rsi, rbx"], 0x3674b03)
    ]:
        ins = decode(node, start)
        keys = list(ins)
        j = keys.index(call)
        for p, op in zip(keys[j-len(args):j], args, strict=True):
            expect(ins, p, op)
        need(direct(ins[call]) == dest, "split entry")
        cleanup, = [i for i in ins.values() if call < i.address < install
                    and i.mnemonic == "call" and i.bytes[0] == 0xe8]
        drains.add(direct(cleanup))
        top = start == 0x44732a0
        reg = "r14" if top else "rbx"
        pos = keys.index(install)
        for k, op in enumerate([
            "xmm0, xmmword ptr [rsp + " + ("8]" if top else "0x10]"),
            "xmm1, xmmword ptr [rsp + " + ("0x18]" if top else "0x20]"),
            f"xmmword ptr [{reg} + 0x10], xmm1", f"xmmword ptr [{reg}], xmm0"
        ]):
            expect(ins, keys[pos + k], "movups " + op)
        print("caller", hex(start), hex(node.fdes[start]["end"]), hex(call),
              "->", hex(dest), "install", hex(install), body(node, start)[:call-start+5].hex())
    drain, = drains
    return drain


def predict(node, funcs, relative):
    """Make the two placement plans without consuming either parent's text."""
    sym = root(funcs)
    split, = instances(node, funcs, child(funcs, sym, 88))
    length, = instances(node, funcs, child(funcs, sym, 120))
    drain = contexts(node)
    need(drain in instances(node, funcs, child(funcs, sym, 759)), "caller drain")

    # The volume writer uses user +0x28 and aggregate +0x2f8. Its two entry
    # functions independently reach the two copies of Vec::from_iter.
    writer = decode(node, 0x44896f0)
    expect(writer, 0x4489ed6, "add rsi, 0x28")
    expect(writer, 0x448a14f, "add r13, 0x2f8")
    expect(writer, 0x448a161, "mov rsi, r13")
    collectors = [direct(decode(node, direct(writer[call]))[site])
                  for call, site in [(0x448a168, 0x3cd2e97), (0x4489ee9, 0x3cd62f7)]]
    need(set(collectors) == instances(node, funcs, child(funcs, sym, 630))
         and len(set(collectors)) == 2, "two collectors")

    cleanups = instances(node, funcs, child(funcs, sym, 1554))
    live = {addr for addr in cleanups if direct(decode(node, addr)[addr+150]) == drain}
    refs = outside_refs(node, live)
    owner = decode(node, 0x3d12d90)
    expect(owner, 0x3d13372, "lea rdi, [rbx + 0x4d0]")
    aggregate = direct(owner[0x3d13379])
    need(0x3d13379 in refs[aggregate], "owner cleanup")
    taken = set(relative.values())
    user, = [addr for addr in live if not refs[addr] and addr not in taken]
    need((len(cleanups), len(live)) == (61, 20) and aggregate != user, "cleanup selection")
    print("cleanup candidates", len(cleanups), "sharing drain", len(live))
    for addr in sorted(live):
        print(hex(addr), "E8/E9 outside splits", len(refs[addr]),
              "RELATIVE", addr in taken, "first", hex(min(refs[addr], default=0)))

    # Other monomorphizations on each side of the parents agree on the
    # literal and both rustc Locations. Check content separately below.
    constants = set()
    for va, sites in [(0x3bed8a0, [0x3bedac7, 0x3bedace, 0x3bee2fb]),
                      (0x3cec4e0, [0x3cec6fe, 0x3cec705, 0x3cecb65]),
                      (0x3cecbf0, [0x3ced063, 0x3ced06a, 0x3ced07c])]:
        ins = decode(node, va)
        need(all(ins[p].mnemonic == "lea" for p in sites), "peer")
        constants.add(tuple(rip(ins[p]) for p in sites))
    (message, deque, tree), = constants
    plans = []
    for collect, drop in zip(collectors, (aggregate, user), strict=True):
        known = {88: split, 120: length, 572: message, 579: deque, 630: collect,
                 759: drain, 943: collect, 1015: drain, 1458: tree, 1554: drop}
        plans.append(known)
        print("non-imported placements", {k: hex(v) for k, v in known.items()})
    return plans


def rodata(node, va, size):
    for k in (".rodata", ".data.rel.ro"):
        sec = node.secs[k]
        off = va - sec["address"]
        if 0 <= off and off + size <= sec["size"]:
            at = sec["offset"] + off
            return node.data[at:at+size]
    raise ValueError(f"constant outside data sections {va:#x}")


def constant(funcs, path, symbol, node, relative, va):
    """Resolve the local section or a promoted symbol from a sibling CGU."""
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    sec = obj.get_section_by_name(symbol)
    if sec is None:
        found = []
        for p in sorted({f[2] for f in funcs.values()}):
            other = ELFFile(io.BytesIO(p.read_bytes()))
            for s in other.get_section_by_name(".symtab").get_symbol_by_name(symbol) or []:
                if s["st_shndx"] != "SHN_UNDEF":
                    need((s["st_value"], s["st_size"]) == (0, 24), "promoted location")
                    found.append((other, other.get_section(s["st_shndx"])))
        (obj, sec), = found
    raw = sec.data()
    if sec.name.startswith(".rodata"):
        need(raw and rodata(node, va, len(raw)) == raw, "literal data")
        return raw.decode()
    need(sec.name.startswith(".data.rel.ro") and len(raw) == 24, "Location section")
    links = obj.get_section_by_name(".rela" + sec.name)
    link, = links.iter_relocations()
    need((link["r_offset"], link["r_info_type"]) == (0, 1),
         "Location path R_X86_64_64")
    sym = obj.get_section(links["sh_link"]).get_symbol(link["r_info_sym"])
    ref = obj.get_section(sym["st_shndx"])
    length, line, col = struct.unpack("<QII", raw[8:])
    off = sym["st_value"] + link["r_addend"]
    need(0 <= off <= ref.data_size - length, "Location path offset")
    file = ref.data()[off:off+length]
    need(len(file) == length and file.startswith(b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/"),
         "rustc path")
    need(rodata(node, va+8, 16) == raw[8:]
         and rodata(node, relative[va], length) == file, "Location contents")
    return f"{file.decode()}:{line}:{col}"


def operands(node, va):
    ins = decode(node, va)
    fields = {}
    for pc, i in ins.items():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.x86.X86_OP_IMM:
            need(i.operands[0].imm in ins, "branch target")
        if "rip" in i.op_str:
            fields[pc-va+i.disp_offset] = (2 if i.mnemonic == "lea" else 9, rip(i))
        elif i.mnemonic == "call" and i.operands[0].type == cs.x86.X86_OP_IMM:
            fields[pc-va+i.imm_offset] = (4, direct(i))
    return fields


def external(rows, slots):
    return {r["offset"]: slots[r["kind"], r["symbol"]] for r in rows
            if r["kind"] == 9 or r["symbol"] == "_Unwind_Resume"}


def place(code, fields, plan, va):
    need(len(plan) == len(fields), "one destination per relocation")
    out = bytearray(code)
    for r in fields:
        p = r["offset"]
        need(r["kind"] in (2, 4, 9) and r["width"] == 4 and r["addend"] == -4
             and out[p:p+4] == bytes(4), "RELA placeholder")
        struct.pack_into("<i", out, p, plan[p] + r["addend"] - (va + p))
    return bytes(out)


def check_decisions(node, va):
    ins = decode(node, va)
    for pos, op in [(10, "sub rsp, 0xe8"), (53, "mov r13, qword ptr [r14 + 0x18]"),
                    (231, "cmp dword ptr [r10], esi"), (274, "cmovl rdx, r8"),
                    (298, "setl r12b"), (350, "cmp rax, 0x1f"),
                    (530, "cmovl rdx, r8"), (553, "setl r12b"),
                    (802, "cmp r13, 0x1f"), (1362, "mov qword ptr [r14 + 0x18], r12")]:
        expect(ins, va+pos, op)
    for pos, op, target in [(37, "jno", 178), (234, "jge", 1059),
                            (354, "ja", 802), (806, "ja", 1394)]:
        expect(ins, va+pos, f"{op} {va+target:#x}")


def control_parent(node, va, code, fields, plan, other, linked):
    raw = body(node, va)
    masks = {i for r in fields for i in range(r["offset"], r["offset"]+4)}
    for p in range(len(raw)):
        damaged = bytearray(raw)
        damaged[p] ^= 1
        need(elf.bp.compare(code, damaged, elf.strip(fields))["relocation_qualified"]
             == (p in masks), "mask coverage")
        need(linked != damaged, "placed byte corruption")
    for p in plan:
        need(place(code, fields, {**plan, p: plan[p]+1}, va) != raw, "wrong referent")
    for keys in [[630, 943], [1554], [630, 943, 1554]]:
        wrong = {**plan, **{k: other[k] for k in keys}}
        need(place(code, fields, wrong, va) != raw, "twins mixed")
    for shift in (-1, 1):
        need(node.body(va+shift, len(raw)) != linked, "shifted start")
    print("rejected", len(raw), "single-bit byte edits,", len(plan),
          "destination edits, three sibling substitutions, two shifts")


def variants(directory, lib, node):
    records = {}
    before = build(directory / "baseline", lib, OLD / "split.rs", 2)
    for name in ("split", "split_b"):
        code, rows, _ = before[name]
        need(code == (OLD / "bodies.bin").read_bytes() and len(code) == 1631
             and len(rows) == 20 and rows[6]["offset"] == 660
             and rows[6]["symbol"] == "_rjem_sdallocx", "old compiler miss")
        print("baseline", name, len(code), elf.sha(code), "20 fields including sdallocx +660")
    text = (HERE / "split.rs").read_text()
    raw = body(node, PARENTS[0])
    for key, old, new, size in [
        ("unsigned", "i32", "u32", 1594), ("inclusive", "key < bound", "key <= bound", 1613),
        ("threshold", "len() < 32", "len() < 31", 1572),
        ("skip_suffix", "suffix.demote();", "", 1256),
        ("array", "(u64, u64)", "[u64; 2]", 1572),
    ]:
        src = directory / (key + ".rs")
        need(old in text, key)
        trial = text.replace(old, new)
        if key == "skip_suffix":
            trial = trial.replace("let mut suffix =", "let suffix =")
        src.write_text(trial)
        funcs = build(directory / key, lib, src)
        name = root(funcs)
        code, rows, _ = funcs[name]
        need(len(code) == size, key)
        result = dict(length=size, body_sha256=elf.sha(code))
        if len(raw) == size:
            metric = elf.bp.compare(code, raw, elf.strip(rows))
            diff = metric["non_relocation_difference_offsets"]
            need(diff == ([353, 805] if key == "threshold" else []), key)
            result["outside_differences"] = diff
        if key == "array":
            sizes = [len(funcs[child(funcs, name, off)][0]) for off in [88, 630]]
            need(sizes == [2219, 673], "parent-only false positive")
            result["split_collect_lengths"] = sizes
        print("source control", key, result)
        records[key] = result
    return records


def verify(node, funcs, repeat):
    sym = root(funcs)
    entry, rel, _ = funcs[sym]
    need(len(entry) == 1572 and len(rel) == 19 and sym == root(repeat), "whole split")
    # The Image parser has already verified the digest and read the FDEs.
    # Erase both entire text ranges in memory during address selection.
    original = node.data
    hidden = bytearray(original)
    for va in PARENTS:
        at = node._offset(".text", va)
        need(node.fdes[va]["end"] - va == len(entry), "held-out parent extent")
        hidden[at:at+len(entry)] = bytes(len(entry))
    node.data = bytes(hidden)
    del hidden
    try:
        need(all(body(node, va) == bytes(len(entry)) for va in PARENTS), "holdout")
        slots, relative = external_slots(node)
        plans = predict(node, funcs, relative)
        for plan in plans:
            plan.update(external(rel, slots))
        linked = [place(entry, rel, plan, va) for plan, va in zip(plans, PARENTS, strict=True)]
    finally:
        node.data = original
    print("placed both parents with both 1572-byte text ranges erased in memory")
    queue = dict.fromkeys(PARENTS, sym)
    seen, records, offsets = {}, [], {}
    originals = bytearray()
    while queue:
        va = next(iter(queue))
        symbol = queue.pop(va)
        if va in seen:
            need(seen[va] == symbol, "same helper")
            continue
        seen[va] = symbol
        code, fields, path = funcs[symbol]
        raw = body(node, va)
        need((code, fields) == repeat[symbol][:2] and len(raw) == len(code), "repeat and FDE")
        obj = frame(path, symbol)
        target = node.frame(va)
        need(obj == frame(repeat[symbol][2], symbol), "repeat frame")
        for key in FRAME:
            need(obj[key] == target[key], (key, hex(va)))
        metric = elf.bp.compare(code, raw, elf.strip(fields))
        need(metric["relocation_qualified"], ("non-RELA difference", hex(va)))
        decoded = operands(node, va)
        need(len(decoded) == len(fields), "all operands")
        if va in PARENTS:
            ix = PARENTS.index(va)
            plan = plans[ix]
            need(linked[ix] == raw and len(target["sites"]) == 8, "predicted body")
            need(metric["raw_equal_bytes"] == 1500 and metric["non_relocation_bytes"] == 1496,
                 "parent comparison counts")
            check_decisions(node, va)
            print("target", hex(va), raw.hex())
            control_parent(node, va, code, fields, plan, plans[1-ix], linked[ix])
        else:
            # Nested calls are checked by destination and content. Unlike the
            # parent placements these are observations, not held-out predictions.
            plan = {p: d for p, (_, d) in decoded.items()}
            need(place(code, fields, plan, va) == raw, "nested relocation")
        refs = []
        for row in fields:
            off, kind, name = row["offset"], row["kind"], row["symbol"]
            addr = plan[off]
            need(decoded[off] == (kind, addr), "operand kind or destination")
            ref = {"symbol": stable(name), "resolved": hex(addr)}
            if kind == 2:
                ref["value"] = constant(funcs, path, name, node, relative, addr)
            elif kind == 4 and name != "_Unwind_Resume":
                fn = child(funcs, symbol, off)
                need(queue.setdefault(addr, fn) == fn, "same direct object symbol")
            else:
                need(slots[kind, name] == addr, "external placement")
                if kind == 9 and name not in ("memcpy", "memmove"):
                    need(relative[addr] in node.fdes, "relative function")
                    ref["points_to"] = hex(relative[addr])
            refs.append({**row, **ref})
        if symbol not in offsets:
            offsets[symbol] = len(originals)
            originals.extend(code)
        print(hex(va), "bytes", len(code), "raw", metric["raw_equal_bytes"],
              "outside", metric["equal_non_relocation_bytes"], "fields", len(refs),
              "FDE", hex(target["fde"]), "LSDA", len(obj["lsda"] or b""), "sites", len(obj["sites"] or ()))
        records.append(dict(start=va, end=va+len(raw), role="parent" if va in PARENTS else "helper",
                            file_offset=node._offset(".text", va), symbol=stable(symbol),
                            source_offset=offsets[symbol], source_body_sha256=elf.sha(code),
                            target_body_sha256=elf.sha(raw), relocations=refs, comparison=metric,
                            frame=target))
    need(len(seen) == 13 and len(offsets) == 10, "two parents and eleven helper FDEs")
    return records, bytes(originals), b"".join(linked)


def main():
    directory, lib = map(Path, sys.argv[1:3])
    need(sys.argv[3:] in ([], ["--write"]), "arguments")
    node = uw.load_target()
    print("node #115", uw.SHA256, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    print("compiler", *FLAGS, REMAP, "-Ccodegen-units=8", HERE / "split.rs")
    a, b = (build(directory / run, lib, HERE / "split.rs") for run in ("a", "b"))
    records, original, linked = verify(node, a, b)
    controls = variants(directory, lib, node)
    doc = dict(work_item=HERE.name, target="node115", sha256=uw.SHA256,
               compiler_flags=FLAGS + [REMAP, "-Ccodegen-units=8"], records=records, controls=controls)
    for label, group in [("split", records[:2]), ("existing helper", records[2:])]:
        print(label, len(group), "FDEs", *(f"{k}={sum(r['comparison'][k] for r in group)}"
              for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "equal_non_relocation_bytes")))
    print("unplaced object", original[:1572].hex())
    for name, data in [
        ("bodies.bin", original), ("placed.bin", linked),
        ("records.json", (json.dumps(doc, indent=1, default=bytes.hex, sort_keys=True) + "\n").encode())
    ]:
        path = HERE / name
        if sys.argv[3:]:
            path.write_bytes(data)
        need(path.read_bytes() == data, name)
        print(name, len(data), elf.sha(data))


if __name__ == "__main__":
    main()
