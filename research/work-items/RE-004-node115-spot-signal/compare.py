"""Static #115 comparison of the entire spot quantity signal caller. No registry delta."""
import argparse
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA = 0x2d32af0
SITES = {VA: [0x2d2ec26, 0x2d31455, 0x2d3265b, 0x2d329a5, 0x2d34731, 0x2d34f45]}
TRIPLE = "x86_64-unknown-linux-gnu"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j5",
         "--target", TRIPLE, "--manifest-path", str(HERE.relative_to(ROOT) / "harness/Cargo.toml")]
FLAGS = "-C save-temps -Awarnings"
FREE = ("_rjem_sdallocx", 9, 0x64df4a0)
COPY = ("memcpy", 9, 0x64df508)
CALLS = [("6remove", 4, 0x2d2d020), ("7dispose", 4, 0x2df6730), FREE,
         ("7running", 4, 0x2a81550), ("7trigger", 4, 0x2a80cb0),
         COPY, ("grow_one", 9, 0x64e4f88), COPY,
         ("drop_in_place", 4, 0x2ddd6e0), ("panic_in_cleanup", 9, 0x64df4c0),
         FREE, ("_Unwind_Resume", 4, 0x63f0a50)]
GOT = {0x64df4a0: 0x635de30, 0x64e4f88: 0x5962310, 0x64df4c0: 0x1680cab}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def frame(data, at):
    return data[at:at + 4 + struct.unpack_from("<I", data, at)[0]]


def dest(raw, va, pos):
    return va + pos + 4 + struct.unpack_from("<i", raw, pos)[0]


def incoming(text, base, frames):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    result = {VA: []}
    for code in (b"\xe8", b"\xe9"):
        pos = text.find(code)
        while 0 <= pos < len(text) - 4:
            va = dest(text, base, pos + 1)
            if va in result:
                site = base + pos
                start, = [f["start"] for f in frames.values() if f["start"] <= site < f["end"]]
                ins = list(md.disasm(text[start-base:pos+5], start))[-1]
                check(ins.address == site and ins.mnemonic in ("call", "jmp"), "xref boundary")
                result[va].append(dict(site=site, caller=start, op=ins.mnemonic, raw=ins.bytes.hex()))
            pos = text.find(code, pos + 1)
    for va, rows in result.items():
        rows.sort(key=lambda r: r["site"])
        check([r["site"] for r in rows] == SITES[va], "missing xref")
    return result


def decode(raw, base):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(raw, base))
    check(len(ins) == 137 and ins[-1].address + ins[-1].size == base + len(raw), "extent")
    return ins


def pc(ins, addr):
    return next(i for i, x in enumerate(ins) if x.address == addr)


def calls(obj, idx, original, rebuilt):
    table, = [s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == idx]
    syms = obj.get_section(table["sh_link"])
    edges = []
    for a, b, rel, (role, kind, addr) in zip(
            [x for x in original if x.mnemonic == "call"],
            [x for x in rebuilt if x.mnemonic == "call"],
            table.iter_relocations(), CALLS, strict=True):
        sym = syms.get_symbol(rel["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        opcode = b"\xe8" if kind == 4 else b"\xff\x15"
        check(a.bytes[:-4] == b.bytes[:-4] == opcode and b.bytes[-4:] == bytes(4)
              and role in name and rel["r_offset"] == b.address + len(opcode)
              and rel["r_info_type"] == kind and rel["r_addend"] == -4, "object call")
        check(dest(a.bytes, a.address, len(opcode)) == addr, "redirected call")
        edges.append(dict(site=a.address, source_offset=b.address, target=addr,
                          symbol=name, relocation=kind, addend=-4))
    return edges


def normalized(x, ins, rebuilt):
    if x.mnemonic.startswith("j"):
        return (x.mnemonic, pc(ins, x.operands[0].imm))
    if x.mnemonic == "call":
        return "call"  # ordered pairs and destinations checked by calls()
    ops = x.op_str
    if rebuilt and 9 <= pc(ins, x.address) < 104:
        ops = re.sub(r'\br(13|15)\b', lambda m: 'r15' if m[1] == '13' else 'r13', ops)
    return x.mnemonic, ops


def labels(name, n):
    return [(name, i) for i in range(n)]


def copies(block, rebuilt, event):
    # Distinct symbolic byte for each input. Each read must be initialized.
    memory, regs, writes = {}, {}, set()
    key, user = ("r13", "r15") if rebuilt else ("r15", "r13")
    if event:
        regs[key] = labels("key", 8)
        sources = [(user, 0, "address", 20), ("r12", 0, "time", 12),
                   ("r14", 0, "reason", 24), ("rsp", 0x88, "view", 120)]
    else:
        sources = [("rsp", 8, "removed", 112)]
    for base, offset, name, size in sources:
        memory.update({(base, offset+i): v for i, v in enumerate(labels(name, size))})

    def read(base, offset, n):
        data = [memory.get((base, offset+i)) for i in range(n)]
        check(None not in data, "read outside inputs")
        return data

    def write(offset, data):
        for i, byte in enumerate(data, offset):
            check(("rsp", i) not in memory, "overlapping store")
            memory["rsp", i] = byte
            writes.add(i)

    for x in block:
        if x.mnemonic == "call":
            check(event and regs.get("edx") == 144 and regs.get("rsi") == 0x170
                  and regs.get("rdi") == 0x208, "detail memcpy")
            write(0x208, read("rsp", 0x170, 144))
            regs = {key: regs[key]}
            continue
        dst, src = x.operands
        if x.mnemonic == "lea":
            check(x.reg_name(src.mem.base) == "rsp" and not src.mem.index, "LEA")
            regs[x.reg_name(dst.reg)] = src.mem.disp
            continue
        check(x.mnemonic in ("mov", "movaps", "movups"), "copy opcode")
        reg = x.reg_name
        if src.type == cs.CS_OP_IMM:
            check(dst.type == cs.CS_OP_REG and reg(dst.reg) == "edx", "copy length")
            regs["edx"] = src.imm
            continue
        mem = src if src.type == cs.CS_OP_MEM else dst
        base, offset = reg(mem.mem.base), mem.mem.disp
        check(mem.type == cs.CS_OP_MEM and not mem.mem.index and not mem.mem.segment
              and dst.size == src.size and (x.mnemonic != "movaps" or
              (base == "rsp" and offset % 16 == 0)), "copy addressing")
        if mem is src:
            name = reg(dst.reg)
            if name in ("eax", "rax"):
                regs.pop("rax", None)
                regs.pop("eax", None)
            check(name in ("eax", "rax", "xmm0", "xmm1", "xmm2", "xmm3"), "scratch")
            regs[name] = read(base, offset, src.size)
        else:
            data = regs.get(reg(src.reg))
            check(base == "rsp" and data is not None and len(data) == dst.size, "copy store")
            write(offset, data)
    if not event:
        check(read("rsp", 0x100, 112) == labels("removed", 112)
              and writes == set(range(0x100, 0x170)), "removed row")
        return
    expected = sum([labels(name, n) for name, n in
                    [("view", 120), ("reason", 24), ("key", 8), ("time", 12), ("address", 20)]], [])
    check(read("rsp", 0x208, 184) == expected and
          writes == set(range(0x170, 0x200)) | set(range(0x208, 0x2c0)), "signal payload")


def compare_flow(a, b):
    for i in range(137):
        if 46 <= i < 60 or 70 <= i < 103:
            continue
        check(normalized(a[i], a, False) == normalized(b[i], b, True), f"operation {i}")
    for ins, rebuilt in [(a, False), (b, True)]:
        for x in ins:
            if x.mnemonic.startswith("j"):
                j = pc(ins, x.operands[0].imm)
                check(not (46 < j < 60 or 70 <= j < 103), "branch into copy")
        check(ins[103].op_str == "qword ptr [rsp + 0x200], 4", "tag")
        copies(ins[46:60], rebuilt, False)
        copies(ins[70:103], rebuilt, True)


def lsda_map(table, ins):
    check(table[:5] == bytes.fromhex("ff9b290122") and
          table[39:] == bytes.fromhex("7f0000000000000000"), "LSDA shape")
    blob = BytesIO(table[5:39])

    def uleb():
        n = 0
        for shift in (0, 7):
            byte, = blob.read(1)
            n |= (byte & 127) << shift
            if byte < 128:
                return n
        raise ValueError("unexpected LSDA operand")

    actions = []
    while blob.tell() < 34:
        start, length, pad, action = uleb(), uleb(), uleb(), uleb()
        for i, x in enumerate(ins):
            if x.mnemonic == "call" and start <= x.address-ins[0].address < start+length:
                actions.append([i, pc(ins, ins[0].address+pad) if pad else None, action])
    return actions


def unwind(obj, idx, data, f, a, b):
    syms = obj.get_section_by_name(".symtab")
    eh = obj.get_section_by_name(".eh_frame").data()
    rels = list(obj.get_section_by_name(".rela.eh_frame").iter_relocations())
    start, = [r for r in rels if syms.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
    off = start["r_offset"] - 8
    cie = off + 4 - struct.unpack_from("<I", eh, off + 4)[0]
    src, dst = frame(eh, off), frame(data, f["fde"])
    c, d = frame(eh, cie), frame(data, f["cie"])
    ref, = [r for r in rels if r["r_offset"] == off + 17]
    lsda = obj.get_section(syms.get_symbol(ref["r_info_sym"])["st_shndx"]).data()
    target = data[f["lsda"]:f["lsda"]+48]
    check(len(lsda) == 48 and [v[1:] for v in lsda_map(lsda, b)] ==
          [v[1:] for v in lsda_map(target, a)], "cleanup map")
    check(c[:19]+c[23:] == d[:19]+d[23:], "CIE")
    # DW_CFA_advance_loc2 just before the epilogue's first CFA update.
    pos = dst.index(b"\x03\x9d\x02\x0e\x30")
    check(src[pos:pos+3] == b"\x03\x9b\x02" and
          src[21:pos] == dst[21:pos] and src[pos+3:] == dst[pos+3:]
          and a[117].address - VA - 16 == 0x29d and b[117].address - 16 == 0x29b, "CFI")
    return dict(target_cie=d.hex(), object_cie=c.hex(), target_frame=dst.hex(),
                object_frame=src.hex(), target_lsda=target.hex(), object_lsda=lsda.hex(),
                call_pad_action=lsda_map(target, a), object_call_pad_action=lsda_map(lsda, b))


def analyze(obj, idx, data, f, raw):
    body = obj.get_section(idx).data()
    check(len(body) == 748 and len(raw) == 750, "changed extent")
    a, b = decode(raw, VA), decode(body, 0)
    edges = calls(obj, idx, a, b)
    compare_flow(a, b)
    frames = unwind(obj, idx, data, f, a, b)
    changed = {}
    for label, i in [("redirect", 19), ("row_store", 47), ("time_store", 79),
                     ("user_store", 75), ("event_tag", 103), ("stride", 109),
                     ("failure_branch", 21)]:
        bad = bytearray(raw)
        pos = a[i].address - VA + (1 if label == "failure_branch" else a[i].size-1)
        bad[pos] ^= 1
        try:
            altered = decode(bytes(bad), VA)
            calls(obj, idx, altered, b)
            compare_flow(altered, b)
        except ValueError as exc:
            changed[label] = [pos, str(exc)]
        else:
            raise ValueError("accepted mutation " + label)
    mismatches = [i for i in range(len(raw)) if body[i:i+1] != raw[i:i+1]]
    return dict(source_body=body.hex(), source_sha256=sha(body), target_body=raw.hex(),
                target_sha256=sha(raw), raw_equal_positions=len(raw)-len(mismatches),
                difference_or_missing_offsets=mismatches, relocation_qualified=False,
                calls=edges, unwind=frames, controls=changed)


def build(directory):
    subprocess.run(BUILD, cwd=ROOT, env=dict(os.environ, CARGO_TARGET_DIR=directory, RUSTFLAGS=FLAGS),
                   check=True, stdout=subprocess.DEVNULL)
    return candidate(Path(directory))


def candidate(directory):
    found = []
    for path in (directory / TRIPLE / "release/deps").glob("signal_probe-*.signal_model-*.rcgu.o"):
        obj = ELFFile(BytesIO(path.read_bytes()))
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and "6signal17h" in s.name:
                idx = s["st_shndx"]
                check(s["st_value"] == 0 and s["st_size"] == obj.get_section(idx)["sh_size"],
                      "incomplete symbol")
                found.append((obj, idx, s.name))
    one, = found
    return one


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in compiler, "rustc")
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "node digest")
    node = ELFFile(BytesIO(data))
    text = node.get_section_by_name(".text")
    frames = {r["start"]: r for r in eh_frame_records(data)[1]}
    f = frames[VA]
    refs = incoming(text.data(), text["sh_addr"], frames)[VA]
    dyn = node.get_section_by_name(".rela.dyn")
    check({addr: (kind, v) for addr, kind, v in struct.iter_unpack("<QQq", dyn.data())
           if addr in GOT} == {addr: (8, v) for addr, v in GOT.items()}, "GOT addends")
    memcpy, = [r for r in dyn.iter_relocations() if r["r_offset"] == COPY[2]]
    check(memcpy["r_info_type"] == 6 and
          node.get_section(dyn["sh_link"]).get_symbol(memcpy["r_info_sym"]).name == "memcpy",
          "copy binding")
    offset = VA - text["sh_addr"] + text["sh_offset"]
    raw = data[offset:offset+f["end"]-VA]
    runs = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            obj, idx, name = build(tmp)
            runs.append(dict(symbol=name, **analyze(obj, idx, data, f, raw)))
    check(runs[0] == runs[1], "rebuild drift")
    row = runs[0]
    doc = dict(node115=DIGEST, compiler=compiler, build=BUILD, flags=FLAGS,
               frame=f, file_offset=offset, xrefs=refs, got=GOT, **row)
    output = HERE / "comparison.json"
    encoded = (json.dumps(doc, indent=2) + "\n").encode()
    if args.generate:
        output.write_bytes(encoded)
    check(output.read_bytes() == encoded, "stale comparison")
    print("RE-004 #115", DIGEST, hex(VA), "two independent builds", row["source_sha256"])
    print("object 748 B, target 750 B,", row["raw_equal_positions"], "raw equal positions, unqualified")
    print("137 instructions each, 6 direct call sites in 5 FDEs, 12 outgoing calls, 2 symbolic copy checks")
    print("call index, landing pad index, action", row["unwind"]["call_pad_action"])
    print("rejected mutations", row["controls"])


if __name__ == "__main__":
    main()
