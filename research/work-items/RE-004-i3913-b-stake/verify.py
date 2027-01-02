"""Static selector data audit and independent arithmetic probe for #3913."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import require
from fde_extents import fde_extents

image_tools = runpy.run_path(str(HERE.parent / "RE-004-node115-stake-discount-json-pretty/verify.py"))["image_tools"]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SELECTORS = {0x54C2AF0: (0x926A1C, 0x5B7A610), 0x54C4510: (0x926A30, 0x5B9C890)}
DRIVERS = {0x54C6F10: 0x5B33240, 0x54C7B10: 0x5B33D50}
VTABLES = {0x648C498, 0x6476B20}
DEFAULTS = {0x64FD958: 80, 0x64FDA80: 120}
CONVERSION = (0x451210, 0x450170, 0x459380)
CONSTANTS = {
    0x451210: struct.pack("<II", 0x43300000, 0x45300000),
    0x450170: struct.pack("<dd", 2**52, 2**84),
    0x459380: struct.pack("<d", 10000),
    0x4592B0: struct.pack("<d", 1),
    0x459360: struct.pack("<d", 2**63),
    0x458D58: struct.pack("<d", 2**64 - 2048),
    0x459090: struct.pack("<d", 2**64),
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def decode(body, start):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    ins = list(decoder.disasm(body, start))
    require(ins and ins[-1].address + ins[-1].size == start + len(body), "incomplete decode")
    return ins


def table_targets(start, table, data):
    require(len(data) == 20, "jump table extent")
    targets = [table + d for d in struct.unpack("<5i", data)]
    require(targets == [start + i for i in (0x1870, 0x18DA, 0x1944, 0x19AE, 0x8DB)],
            "VIP rate destinations")
    return list(map(hex, targets))


def stake_checks(start, ins):
    ops = {i.address - start + 0x54C2AF0: i.mnemonic + " " + i.op_str for i in ins}
    delta = start - 0x54C2AF0
    checks = {
        0x54C35C9: "cmp byte ptr [rax], 2", 0x54C362B: "cmp byte ptr [rax], 2",
        0x54C36C3: "cmp byte ptr [rax], 1", 0x54C371C: "cmp byte ptr [rax], 1",
        0x54C374C: "cmove rax, qword ptr [rsp + 0x18]",
        0x54C3773: "cmp qword ptr [rsp + 0x1f0], 1",
        0x54C378D: f"movabs rcx, {hex(10**17)}", 0x54C379F: "cmove rsi, rcx",
        0x54C37DD: "test rax, rax", 0x54C37E0: f"je {hex(0x54C3C5C + delta)}",
        0x54C3891: "call r13", 0x54C3953: "mov r13, qword ptr [r14]",
        0x54C39CF: f"call {hex(SELECTORS[start][1])}", 0x54C39DC: "cmp ebx, 0x1a2",
        0x54C39E2: f"jne {hex(0x54C3B12 + delta)}",
        0x54C3A37: "add rax, r12", 0x54C3A3A: f"jb {hex(0x54C3A4A + delta)}",
        0x54C3A5C: "cmovb r13, rax", 0x54C3A78: "sub rax, qword ptr [rsp + 0x30]",
        0x54C3A7D: "cmovae rbx, rax", 0x54C3A9D: "sub r12, rbx",
        0x54C3AA0: "setb al", 0x54C3AAE: "sete cl", 0x54C3AB1: "or cl, al",
        0x54C3AB3: f"jne {hex(0x54C3C5C + delta)}", 0x54C3AFB: "divsd xmm3, xmm1",
        0x54C3C57: "call 0x5630000",
    }
    for addr, op in checks.items():
        require(ops.get(addr) == op, f"stake at {hex(addr + delta)}: {ops.get(addr)}")
    return {hex(a + delta): x for a, x in checks.items()}


def audit(image):
    require(sha(image) == SHA, "wrong #115 image")
    read, got, dyn, name = image_tools(image)
    ends = {f["start"]: f["end"] for f in fde_extents(image)[1] if f["section"] == ".text"}
    data, bodies = {}, {}

    def reference(va):
        if got["address"] <= va < got["address"] + got["size"]:
            kind, sym, addr = dyn[va]
            if kind == 6:
                require(name(sym) == "memcmp", "unexpected import")
                return dict(import_name=name(sym))
            require(kind == 8 and addr in ends, "GOT target")
            return dict(function=hex(addr))
        if va in CONSTANTS:
            raw = read(va, len(CONSTANTS[va]))
            require(raw == CONSTANTS[va], "constant")
            return dict(literal=raw.hex())
        if va in DEFAULTS:
            kind, _, init = dyn[va]
            require(kind == 8 and init in ends, "lazy default initializer")
            require(read(va, DEFAULTS[va]) == bytes(DEFAULTS[va]), "default file image")
            return dict(initializer=hex(init), once=hex(va + DEFAULTS[va]))
        if va in (0x64FD9A8, 0x64FDAF8):
            require(read(va, 4) == struct.pack("<I", 3), "once state")
            return dict(initial_state=3)
        if va in VTABLES:
            require(struct.unpack("<5Q", read(va, 40)) == (0, 8, 8, 0, 0), "once vtable")
            slots = [dyn[va + k] for k in (24, 32)]
            require(all(k == 8 and a in ends for k, _, a in slots), "once method")
            return dict(drop=None, size=8, alignment=8, methods=[hex(a) for _, _, a in slots])
        for start, (table, _) in SELECTORS.items():
            if table == va:
                return dict(dispatch=table_targets(start, table, read(table, 20)))
        kind, _, path = dyn[va]
        _, length, line, column = struct.unpack("<QQII", read(va, 24))
        require(kind == 8 and 0 < length < 128, "Location")
        return dict(path=read(path, length).decode(), address=hex(path), line=line, column=column)

    for start in (*SELECTORS, *DRIVERS):
        length = ends[start] - start
        require(length == (6680 if start in SELECTORS else 3067), "FDE extent")
        body = read(start, length)
        ins = decode(body, start)
        refs, calls = {}, {}
        for i in ins:
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    va = i.address + i.size + op.mem.disp
                    refs[hex(i.address)] = hex(va)
                    data[hex(va)] = reference(va)
            if i.mnemonic == "call":
                op = i.operands[0]
                if op.type == X86_OP_IMM:
                    require(op.imm in ends or op.imm == 0x63F0A50, "direct target " + hex(op.imm))
                    calls[hex(i.address)] = hex(op.imm)
                elif op.type == X86_OP_MEM:
                    calls[hex(i.address)] = refs[hex(i.address)]
                else:
                    require(i.op_str == "r13" and refs[hex(i.address - 0x4e)] == "0x64dfb50", "register call")
                    calls[hex(i.address)] = "0x64dfb50"
        entry = dict(end=hex(ends[start]), sha256=sha(body), instructions=len(ins), calls=calls, rip=refs)
        if start in SELECTORS:
            entry["stake"] = stake_checks(start, ins)
            require(list(refs.values()).count(hex(SELECTORS[start][0])) == 6, "VIP references")
            require(all(hex(k) in refs.values() for k in (*CONSTANTS, *VTABLES)), "constants")
        else:
            require(calls[hex(start + 0x35c)] == hex(DRIVERS[start]), "parallel driver")
        bodies[hex(start)] = entry
    chains = {}
    for driver, worker, selector in [(0x54C6F10, 0x5B3CDF0, 0x54C4510),
                                     (0x54C7B10, 0x5B359E0, 0x54C2AF0)]:
        sites = {}
        for src, dst in [(DRIVERS[driver], worker), (worker, selector)]:
            code = decode(read(src, ends[src] - src), src)
            site, = [i.address for i in code if i.mnemonic == "call"
                     and i.operands[0].type == X86_OP_IMM and i.operands[0].imm == dst]
            sites[hex(site)] = hex(dst)
        chains[hex(driver)] = sites
    return dict(target_sha256=SHA, functions=bodies, data=data, parallel_calls=chains)


def extract(out):
    objs = list((out / "release/deps").glob("node115_fee_stake_check-*.node115_fee_stake_check.*.rcgu.o"))
    with next(p for p in objs if b"11stake_level" in p.read_bytes()).open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".symtab")
        fn, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and "11stake_level" in s.name]
        section = elf.get_section(fn["st_shndx"])
        require(fn["st_value"] == 0 and fn["st_size"] == section.data_size, "probe extent")
        body = section.data()
        relocs = list(elf.get_section_by_name(".rela" + section.name).iter_relocations())
        require([r["r_info_type"] for r in relocs] == [4, 2, 2, 2], "probe relocations")
        rows = []
        for r, va in zip(relocs, (None, *CONVERSION), strict=True):
            sym = symbols.get_symbol(r["r_info_sym"])
            sec = elf.get_section(sym["st_shndx"])
            off = r["r_offset"]
            require(r["r_addend"] == -4 and body[off:off+4] == bytes(4), "source field")
            row = dict(offset=off, kind=r["r_info_type"], addend=-4)
            if va is None:
                require("grow_one" in sec.name, "recording sink allocation")
                row.update(helper="RawVec::grow_one", target=None)
            else:
                k = sym["st_value"]
                raw = sec.data()[k:k+len(CONSTANTS[va])]
                require(raw == CONSTANTS[va], "compiler constant")
                row.update(literal=raw.hex(), target=hex(va))
            rows.append(row)
        return dict(length=len(body), sha256=sha(body), raw=body.hex(), fields=rows, credited=False)


def build():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as out:
        env = dict(os.environ, CARGO_HOME=out + "/empty", CARGO_TARGET_DIR=out, RUSTFLAGS="")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release",
                        "-j6", "--", "-Csave-temps"], cwd=HERE / "harness", env=env, check=True)
        return extract(Path(out))


def check_probe(probe):
    body = bytes.fromhex(probe["raw"])
    require(len(body) == probe["length"] and sha(body) == probe["sha256"], "probe hash")
    require(not probe["credited"], "partial function")
    fields = probe["fields"]
    require([r["kind"] for r in fields] == [4, 2, 2, 2], "probe field types")
    for row, va in zip(fields[1:], CONVERSION, strict=True):
        require(row["target"] == hex(va) and row["literal"] == CONSTANTS[va].hex(), "probe literal")
    for r in fields:
        off = r["offset"]
        require(r["addend"] == -4 and body[off:off+4] == bytes(4), "source field")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", action="store_true")
    args = parser.parse_args()
    expected = json.loads((HERE / "records.json").read_text())
    actual = audit((ROOT / "artifacts/node/115/hl-node").read_bytes())
    probe = expected.pop("probe")
    require(actual == expected, "reference drift")
    check_probe(probe)
    print("#115", SHA)
    for va, f in actual["functions"].items():
        print(va, f["instructions"], "instructions", len(f["calls"]), "calls", len(f["rip"]), "RIP references")
    print(len(actual["data"]), "distinct references. No windows credited.")
    if args.build:
        for i in range(2):
            require(build() == probe, "probe drift")
            print("offline build", i + 1, probe["length"], "bytes, three conversion constants verified")


if __name__ == "__main__":
    main()
