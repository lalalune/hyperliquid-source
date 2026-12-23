#!/usr/bin/env python3
"""RE-006 #3915. Offline #115 per-maker and participant evidence. No ELF execution."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from capstone import x86_const as reg
from replay import HERE, ROOT, TARGET, PATHS, MEMCPY, SLOTS, compare, corruptions, lsda, require, x
from fde_extents import eh_frame_records

RUSTC = "rustc 1.95.0 (59807616e 2026-04-14)"
STATIC = ["rustc", "--edition=2021", "--crate-name", "makers", "--crate-type=staticlib",
          "-Copt-level=3", "-Coverflow-checks=yes", "-Cembed-bitcode=yes", "-Crelocation-model=pie",
          "-Cllvm-args=-inline-threshold=120", "-Clto=thin", "-Ccodegen-units=16", "-Csave-temps",
          "-Cpanic=unwind", "-Clinker-plugin-lto=no", "lib.rs"]
FIXTURE = ["rustc", "--edition=2021", "--cfg", "test", "-Copt-level=2", "-Coverflow-checks=yes", "lib.rs"]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
ACTUAL = {**SLOTS, MEMCPY: MEMCPY}
RESUME = 0x63f0a50
ANCHORS = [p[i] for p in PATHS for i in range(2)]
LABELS = {0x44e0810: "dex error drop", 0x50ee900: "participant drop",
          0x5b118c0: "pair drop", 0x594a010: "optional fill drop",
          0x50f0280: "priority error drop", RESUME: "_Unwind_Resume@plt",
          MEMCPY: "memcpy", 0x44895f0: "position", 0x421a520: "reserved",
          0x4487fa0: "fee", 0x447fe90: "limits", 0x4486790: "margins",
          0x5c87d50: "once", 0x1680c30: "Result unwrap", 0x1680c10: "Option unwrap",
          0x1680cab: "panic in cleanup", 0x6355830: "malloc", 0x635de30: "sdallocx",
          0x141e264: "allocation failure"}
for _, side, priority, *_ in PATHS:
    LABELS[side] = "participant"
    LABELS[priority] = "priority"


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def get(image, va, n):
    offset = image.offset(va)
    return image.blob[offset:offset+n]


def decode(data, addr):
    ins = list(MD.disasm(data, addr))
    require(ins and ins[-1].address + ins[-1].size == addr + len(data), f"decode {addr:#x}")
    return ins


def listing(out, insts):
    for ins in insts:
        out.write(f"{ins.address:08x} {ins.bytes.hex():<32} {ins.mnemonic} {ins.op_str}".rstrip() + "\n")


def symbol(image, n):
    off = image.named[".dynsym"]["offset"] + n*24
    at = struct.unpack_from("<I", image.blob, off)[0] + image.named[".dynstr"]["offset"]
    return image.blob[at:image.blob.index(b"\0", at)].decode()


def externals(image):
    rel = image.relative()
    for slot, dest in SLOTS.items():
        require(rel[slot] == dest, f"slot {slot:#x}")
    [(kind, add, ix)] = [(k, a, n) for s, k, a, n in image.relocations() if s == MEMCPY]
    require((kind, add, symbol(image, ix)) == (6, 0, "memcpy"), "memcpy GLOB_DAT")
    thunk = next(MD.disasm(get(image, RESUME, 6), RESUME))
    require(thunk.mnemonic == "jmp" and rip(thunk) == 0x64ee178, "resume thunk")
    plt = image.named[".rela.plt"]
    for pos in range(plt["offset"], plt["offset"]+plt["size"], 24):
        s, info, a = struct.unpack_from("<QQq", image.blob, pos)
        if s == rip(thunk):
            require((info & 0xffffffff, a, symbol(image, info >> 32)) == (7, 0, "_Unwind_Resume"),
                    "resume JUMP_SLOT")
            break
    else:
        raise ValueError("missing resume slot")
    def word(va):
        return rel.get(va, int.from_bytes(get(image, va, 8), "little"))
    require([word(0x648c5f8 + k*8) for k in range(4)] == [0x44e0810, 112, 16, 0x46ef6d0], "error vtable")
    require([word(0x63fe250 + k*8) for k in range(5)] == [0, 8, 8, 0x1568980, 0x155fd80], "once vtable")
    require(get(image, 0x4553c0, 16) == bytes(16), "limit argument")
    require(get(image, 0x7d3212, 43) == b"called `Result::unwrap()` on an `Err` value", "unwrap diagnostic")
    locations = {hex(a): image.location(a, rel) for a in (0x64b65a0, 0x648b990, 0x63fe278, 0x64768d8)}
    require(locations["0x64b65a0"] == ("l1/src/book/book/impl_insert_order.rs", 744, 91), "book anchor")
    require(locations["0x648b990"] == ("l1/src/dex_registry/clearinghouses.rs", 11, 29), "dex anchor")
    return locations


def rip(ins):
    for op in ins.operands:
        if op.type == reg.X86_OP_MEM and op.mem.base == reg.X86_REG_RIP:
            return ins.address + ins.size + op.mem.disp
    return None


def direct_callers(image):
    # Filter byte hits by decoding from this caller's actual FDE start.
    off, b = image.text_bytes()
    pos, rows, cache = -1, [], {}
    while (pos := b.find(b"\xe8", pos+1, len(b)-4)) != -1:
        site = off + pos
        dest = site + 5 + struct.unpack_from("<i", b, pos+1)[0]
        if dest not in ANCHORS:
            continue
        start, end = image.fde(site)
        if start not in cache:
            cache[start] = {i.address: i for i in decode(get(image, start, end-start), start)}
        ins = cache[start].get(site)
        if ins and ins.mnemonic == "call" and ins.operands[0].imm == dest:
            rows.append([hex(start), hex(site), hex(dest)])
    require([int(row[1], 16) for row in rows] ==
            [0x5902f5b, 0x590306b, 0x590acbb, 0x590adcb, 0x591241b, 0x5912435, 0x5912d8b, 0x5912da5],
            "direct caller census")
    return rows


def audit(image, out):
    locations = externals(image)
    fdes = {f["start"]: f for f in eh_frame_records(image.blob, image.sections)[1] if f["start"] in ANCHORS}
    evidence = {"locations": locations, "callers": direct_callers(image), "bodies": {}}
    for maker, side, priority, table, shift in PATHS:
        require(fdes[maker]["lsda"] == table and fdes[side]["lsda"] is None, "LSDA root")
        for start, n in ((maker, 2415), (side, 1048)):
            require(image.exact_fde(start) == (start, start+n), "FDE extent")
            body = get(image, start, n)
            ins = decode(body, start)
            pcs = {i.address for i in ins}
            calls, refs = [], []
            expected = Counter(
                {0x44e0810: 5, 0x421a520: 2, MEMCPY: 6, 0x44895f0: 1, 0x4487fa0: 2,
                 0x447fe90: 2, side: 2, 0x5b118c0: 3, 0x1680c10: 1, 0x4486790: 1,
                 0x5c87d50: 1, 0x1680c30: 1, 0x1680cab: 3, 0x50ee900: 1, RESUME: 2,
                 0x635de30: 1, 0x594a010: 1} if start == maker else
                {0x44895f0: 1, priority: 1, 0x6355830: 2, MEMCPY: 2, 0x50f0280: 1, 0x141e264: 2})
            held = None
            for i in ins:
                op = i.operands[0] if i.operands else None
                addr = rip(i)
                if i.mnemonic.startswith("j"):
                    require(op.type == reg.X86_OP_IMM and op.imm in pcs, "external or unaligned branch")
                if i.mnemonic != "call":
                    if addr:
                        refs.append([hex(i.address), hex(addr)])
                        if addr == MEMCPY:
                            require(i.mnemonic == "mov" and op.reg == reg.X86_REG_R15, "memcpy load")
                            held = MEMCPY
                    if held and reg.X86_REG_R15 in i.regs_access()[1] and addr != MEMCPY:
                        held = None
                    continue
                if op.type == reg.X86_OP_IMM:
                    target, via = op.imm, "rel32"
                elif op.type == reg.X86_OP_REG:
                    require(held == MEMCPY and op.reg == reg.X86_REG_R15, "register call")
                    target, via = MEMCPY, "r15<-0x64df508"
                else:
                    target, via = ACTUAL[addr], hex(addr)
                calls.append([hex(i.address), via, hex(target) if target != MEMCPY else "memcpy", LABELS[target]])
                expected[target] -= 1
            require(not any(expected.values()), f"call set {start:#x} {expected}")
            if start == maker:
                require({v for _, v in refs} == set(map(hex, (
                    0x64f01d8, 0x4553c0, MEMCPY, 0x64b65a0, 0x64f01c0, 0x63fe250, 0x63fe278,
                    0x7d3212, 0x648c5f8, 0x648b990))), "maker refs")
            else:
                require(not refs, "unexpected side data")
            record = {"fde": {k: None if v is None else hex(v) for k, v in fdes[start].items()},
                      "file_offset": hex(image.offset(start)), "bytes": n, "instructions": len(ins),
                      "sha256": sha(body), "calls": calls, "rip_data": refs}
            if start == maker:
                record["lsda"] = [[hex(a), hex(b), hex(c), d] for a, b, c, d in lsda(image, start, table)]
            evidence["bodies"][hex(start)] = record
            out.write(f"\n# node #115 {start:#x} ({n} bytes)\n")
            listing(out, ins)
            print(f"{start:#x} exact FDE {n} B {len(ins)} instructions {len(calls)} calls resolved")
    return evidence


def functions(obj):
    # ELF64 function sections and real symbol-bearing relocations. Read the
    # addend directly, including local STT_SECTION references with no name.
    sh, = struct.unpack_from("<Q", obj, 40)
    size, count, names = struct.unpack_from("<HHH", obj, 58)
    headers = [struct.unpack_from("<IIQQQQIIQQ", obj, sh + i*size) for i in range(count)]
    def string(table, pos):
        base = headers[table][4] + pos
        return obj[base:obj.index(b"\0", base)].decode()
    def name(i):
        return string(names, headers[i][0])
    relas = {s[7]: s for s in headers if s[1] == 4}
    for idx, h in enumerate(headers):
        if not (h[2] & 4 and h[5] and name(idx).startswith(".text.")):
            continue
        rels = []
        if idx in relas:
            r = relas[idx]
            symtab = headers[r[6]]
            for pos in range(r[4], r[4]+r[5], 24):
                field, info, add = struct.unpack_from("<QQq", obj, pos)
                sym, _, _, sec, _, _ = struct.unpack_from("<IBBHQQ", obj, symtab[4] + (info >> 32)*24)
                label = string(symtab[6], sym) if sym else name(sec)
                rels.append((field, info & 0xffffffff, add, label))
        yield name(idx)[6:], (obj[h[4]:h[4]+h[5]], sorted(rels))


def build(out):
    out.mkdir()
    subprocess.run(STATIC + ["--out-dir", out], cwd=HERE, check=True)
    rows = {}
    for path in sorted(out.glob("makers.makers.*.rcgu.o")):
        for sym, rec in functions(path.read_bytes()):
            if sym.startswith("_ZN6makers") and any(x in sym for x in (
                "11participant17h", "5maker17h", "11maker_large17h", "8priority8priority17h")):
                require(sym not in rows, "symbol collision")
                rows[sym] = rec
    require(len(rows) == 6, f"unexpected symbol census {list(rows)}")
    return rows


def placed_constructor(name, rows, start, priority):
    body, rels = rows[name]
    require(len(rels) == 9, "constructor relocation count")
    linked = bytearray(body)
    destinations = []
    for field, kind, addend, symbol_name in rels:
        if "8priority8priority17h" in symbol_name:
            require(symbol_name in rows and kind == 4, "priority symbol")
            target = priority
        elif "drop_in_place$LT$makers..Error$GT$" in symbol_name:
            require(kind == 4, "diagnostic drop relocation")
            target = 0x50f0280
        else:
            require(kind == 9, f"constructor GOT relocation {symbol_name}")
            target = 0x64df498 if symbol_name.endswith("handle_error") else {
                "position": 0x64e4e80, "_rjem_malloc": 0x64df480, "memcpy": MEMCPY}[symbol_name]
        require(addend == -4 and linked[field:field+4] == bytes(4), "RELA input")
        struct.pack_into("<i", linked, field, target + addend - (start + field))
        destinations.append(hex(target))
    return bytes(linked), destinations


def compare_codegen(image, out, rows):
    records = {}
    selected = set()
    for maker, side, priority, *_ in PATHS:
        fragment = "5maker17h" if maker == PATHS[0][0] else "11maker_large17h"
        [m] = [k for k in rows if fragment in k]
        calls = [r[3].removeprefix(".text.") for r in rows[m][1] if "11participant17h" in r[3]]
        require(len(calls) == 2 and calls[0] == calls[1], "maker constructor linkage")
        s = calls[0]
        [p] = [r[3] for r in rows[s][1] if "8priority8priority17h" in r[3]]
        selected.update((m, s, p))
        for name, addr, role in ((m, maker, "maker"), (s, side, "side"), (p, priority, "priority")):
            raw, rels = rows[name]
            target = get(image, addr, image.exact_fde(addr)[1]-addr)
            insts = decode(raw, 0)
            record = {"role": role, "name": name, "bytes": len(raw), "target_bytes": len(target),
                      "raw_sha256": sha(raw), "raw_exact": raw == target,
                      "instructions": len(insts), "relocations": rels}
            out.write(f"\n# Rust unplaced {name} ({len(raw)} bytes)\n")
            listing(out, insts)
            for r in rels:
                out.write(f"+{r[0]:x} R_X86_64 kind={r[1]} add={r[2]} {r[3]}\n")
            if role == "side":
                linked, dest = placed_constructor(name, rows, addr, priority)
                ri, ti = decode(linked, addr), decode(target, addr)
                require([i.mnemonic for i in ri] == [i.mnemonic for i in ti], "constructor opcodes")
                require([i.address for i in ri] == [i.address for i in ti], "constructor instruction boundaries")
                differences = []
                for cand, node in zip(ri, ti):
                    if cand.bytes != node.bytes:
                        differences.append([hex(node.address), node.bytes.hex(), cand.bytes.hex(),
                                            node.mnemonic, node.op_str, cand.op_str])
                        # Verify the actual disp32. Capstone 5.0.7 reports disp_size=2
                        # for cmpw even with ModRM mod=10 and an encoded disp32.
                        require(all(i.disp_offset == 4 and struct.unpack_from("<i", i.bytes, 4)[0] == i.disp
                                    for i in (cand, node)) and
                                all(i.mnemonic in ("mov", "movaps", "lea", "cmp") and any(
                                    op.type == reg.X86_OP_MEM and op.mem.base == reg.X86_REG_RSP
                                    for op in i.operands) for i in (cand, node)) and
                                abs(cand.disp - node.disp) == 112, "non-slot constructor difference")
                        fields = {j for j in range(cand.disp_offset, cand.disp_offset+4)}
                        require(all(a == b or j in fields for j, (a, b) in enumerate(zip(cand.bytes, node.bytes))),
                                "additional constructor difference")
                    if node.mnemonic == "call":
                        require(cand.bytes == node.bytes, "call placement")
                delta = [hex(i) for i, (a, b) in enumerate(zip(target, linked)) if a != b]
                record.update(placed_sha256=sha(linked), placed_exact=linked == target,
                              destinations=dest, differing_offsets=delta, differences=differences)
                print(f"{addr:#x} {len(target)} B placed {len(rels)} real relocations; "
                      f"{len(delta)} differing bytes across {len(differences)} instructions")
            else:
                print(f"{addr:#x} {role} raw {len(raw)} vs {len(target)} B; unplaced")
            records[hex(addr)] = record
    require(selected == set(rows), "both monomorphizations")
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=ROOT/"work"/"re006-i3915-makers")
    args = parser.parse_args()
    out = args.out.resolve()
    require(out.is_relative_to((ROOT/"work").resolve()), "scratch must be below work")
    out.mkdir(parents=True, exist_ok=True)
    version = subprocess.check_output(["rustc", "-V"], text=True).strip()
    require(version == RUSTC and platform.machine() == "x86_64" and sys.platform == "linux", "host/toolchain")
    print("Linux x86_64", version, "Python", platform.python_version(), "Capstone", cs.__version__)
    print(" ".join(STATIC))
    print(" ".join(FIXTURE))
    image = x.load_image(expected=TARGET)
    print("#115", TARGET)
    with (out/"comparison.txt").open("w") as log:
        evidence = audit(image, log)
        with tempfile.TemporaryDirectory(dir=out) as temp:
            a, b = build(Path(temp)/"one"), build(Path(temp)/"two")
            require(a == b, "second build changed symbol bytes or relocation tuples")
            print("two clean static builds agree on all six sections and relocations")
            evidence["rust"] = compare_codegen(image, log, a)
    subprocess.run(FIXTURE + ["-o", out/"fixture"], check=True, cwd=HERE)
    evidence["target"] = TARGET
    evidence["replay"] = compare(image, out)
    evidence["mutants"] = corruptions(image)
    evidence["files"] = {n: sha((out/n).read_bytes()) for n in
                         ("cases.txt", "rust.txt", "node.txt", "comparison.txt")}
    report = (json.dumps(evidence, indent=2, sort_keys=True)+"\n").encode()
    (out/"results.json").write_bytes(report)
    print("results.json", sha(report))
    print("comparison.txt", evidence["files"]["comparison.txt"])
    print("cases.txt", evidence["files"]["cases.txt"])
    print("node.txt == rust.txt", evidence["files"]["node.txt"])


if __name__ == "__main__":
    main()
