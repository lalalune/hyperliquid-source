#!/usr/bin/env python3
"""Static compiler/CFG comparison. Never executes the captured target."""
import hashlib
import io
import json
import subprocess
import sys
from pathlib import Path

import capstone
import elftools

if not __debug__:
    raise RuntimeError("Run without -O: verification uses assertions")
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3d47d20, 0x3d47ebb
SHIM = ROOT / "research/work-items/RE-009-i3910-storage-key-builders-wave1/jem_shim.rs"
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True

def sha(b):
    return hashlib.sha256(b).hexdigest()

def run(args):
    return subprocess.check_output([str(x) for x in args], cwd=ROOT, stderr=subprocess.STDOUT).decode()

def extract(path):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    symtab = elf.get_section_by_name(".symtab")
    if symtab is None:
        return None
    syms = [s for s in symtab.iter_symbols()
            if "encode_storage_key" in s.name and s["st_info"]["type"] == "STT_FUNC"
            and isinstance(s["st_shndx"], int)]
    if not syms:
        return None
    assert len(syms) == 1
    s = syms[0]
    sec = elf.get_section(s["st_shndx"])
    assert s["st_value"] == 0 and s["st_size"] == sec["sh_size"]
    rels = []
    for rsec in elf.iter_sections():
        if rsec["sh_type"] == "SHT_RELA" and rsec["sh_info"] == s["st_shndx"]:
            stab = elf.get_section(rsec["sh_link"])
            for r in rsec.iter_relocations():
                symbol = stab.get_symbol(r["r_info_sym"])
                rels.append(dict(offset=r["r_offset"], type=r["r_info_type"],
                                 addend=r["r_addend"], symbol=symbol.name or elf.get_section(symbol["st_shndx"]).name))
    return sec.data(), sorted(rels, key=lambda x: x["offset"]), s.name

def build(folder):
    folder.mkdir(parents=True, exist_ok=True)
    common = ["rustc", "+1.95.0", "--edition=2024", "-C", "opt-level=3",
              "-C", "overflow-checks=yes"]
    run(common + ["--crate-type=rlib", "--crate-name=jem_shim",
                  "-o", folder / "libjem_shim.rlib", SHIM])
    run(common + ["--crate-type=bin", "--crate-name=storage_key_probe",
                  "-C", "lto=thin", "-C", "codegen-units=1", "-C", "save-temps",
                  "--extern", f"jem_shim={folder / 'libjem_shim.rlib'}",
                  "-o", folder / "probe", HERE / "candidate.rs"])
    found = [v for p in sorted(folder.glob("*.rcgu.o")) if (v := extract(p))]
    assert len(found) == 1
    return found[0]

def source_to_target(o):
    # Explicit instruction-aligned block placement correspondence; no byte rewriting.
    for src, dst, n in [(0, 0, 21), (27, 34, 280), (307, 23, 11), (318, 314, 97)]:
        if src <= o < src + n:
            return dst + o - src
    if o == 21:
        return 21
    raise AssertionError(("unmapped source instruction", o))

def compare(target, source, rels):
    assert len(target) == 411 and len(source) == 415
    ti = {i.address: i for i in CS.disasm(target, 0)}
    si = list(CS.disasm(source, 0))
    assert sum(i.size for i in ti.values()) == 411
    assert sum(i.size for i in si) == 415
    used, calls, branches = set(), [], []
    relbytes = set()
    for r in rels:
        assert r["type"] in (2, 4, 9, 41, 42) and r["addend"] == -4
        relbytes.update(range(r["offset"], r["offset"] + 4))
    for s in si:
        off = source_to_target(s.address)
        assert off not in used
        used.add(off)
        t = ti[off]
        if off == 21:
            assert t.mnemonic == "jns" and t.operands[0].imm == 34
            assert s.mnemonic == "js" and s.operands[0].imm == 307
            assert source_to_target(s.address+s.size) == t.operands[0].imm
            assert source_to_target(s.operands[0].imm) == t.address+t.size
            branches.append(dict(target=off, source=s.address, kind="inverted sign branch; same successors"))
            continue
        assert s.mnemonic == t.mnemonic and s.size == t.size, (s.address, off)
        a, b = bytearray(s.bytes), bytearray(t.bytes)
        if s.group(capstone.CS_GRP_JUMP) and s.operands[0].type == X86_OP_IMM:
            assert source_to_target(s.operands[0].imm) == t.operands[0].imm
            for j in range(s.imm_offset, s.imm_offset+s.imm_size):
                a[j] = b[j] = 0
            branches.append(dict(target=off, source=s.address, kind="local branch",
                                 target_successor=t.operands[0].imm))
        rs = [r for r in rels if s.address <= r["offset"] < s.address+s.size]
        for r in rs:
            local = r["offset"]-s.address
            assert local in (s.disp_offset, s.imm_offset)
            for j in range(local, local+4):
                a[j] = b[j] = 0
            assert t.mnemonic == "call"
            if t.operands[0].type == X86_OP_IMM:
                dest, kind = START+t.operands[0].imm, "direct"
            else:
                op = t.operands[0]
                assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
                dest, kind = START+t.address+t.size+op.mem.disp, "GOT slot"
            calls.append(dict(source_offset=s.address, target_va=hex(START+off),
                              target_destination=hex(dest), kind=kind, relocation=r))
        assert a == b, (hex(s.address), hex(off), a.hex(), b.hex())
    assert used == set(ti)
    assert len(calls) == len(rels)
    return calls, branches, len(si)

def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(data) == DIGEST
    elf = ELFFile(io.BytesIO(data))
    def at(va, n):
        for sec in elf.iter_sections():
            if sec["sh_type"] != "SHT_NOBITS" and sec["sh_addr"] <= va and va+n <= sec["sh_addr"]+sec["sh_size"]:
                return sec.data()[va-sec["sh_addr"]:va-sec["sh_addr"]+n]
        raise AssertionError(hex(va))
    _, fdes, _ = fde_extents(data)
    fs = [f for f in fdes if f["start"] == START]
    assert len(fs) == 1 and fs[0]["end"] == END and fs[0]["section"] == ".text"
    # Confirm the selected caller edge directly, independent of the old table.
    caller = next(CS.disasm(at(0x3d48716, 5), 0x3d48716))
    assert caller.mnemonic == "call" and caller.operands[0].imm == START
    source, rels, name = build(ROOT / "work/worker44/replay-a")
    second, second_rels, second_name = build(ROOT / "work/worker44/replay-b")
    assert (source, rels, name) == (second, second_rels, second_name)
    failure = at(0x141e264,21)
    failure_fde = [f for f in fdes if f["start"] == 0x141e264]
    assert len(failure_fde) == 1 and failure_fde[0]["end"] == 0x141e279
    assert not any(i.mnemonic.startswith("ret") for i in CS.disasm(failure,0x141e264))
    target = at(START, END-START)
    calls, branches, count = compare(target, source, rels)
    dynamic = {}
    for sec in elf.iter_sections():
        if sec["sh_type"] not in ("SHT_RELA", "SHT_REL"):
            continue
        syms = elf.get_section(sec["sh_link"])
        for r in sec.iter_relocations():
            va = r["r_offset"]
            if any(int(c["target_destination"], 16) == va for c in calls if c["kind"] == "GOT slot"):
                dynamic[va] = dict(type=r["r_info_type"], addend=r.entry.get("r_addend"),
                                   symbol=syms.get_symbol(r["r_info_sym"]).name if r["r_info_sym"] else None)
    roles = {
        0x64df480: ("malloc", "allocator ABI only; shim uses libc, target allocator not equated"),
        0x64df508: ("memcpy", "ELF dynamic symbol memcpy"),
        0x64df4a0: ("_rjem_sdallocx", "sized deallocation ABI only; shim ignores size and flags"),
        0x64df498: ("raw_vec12handle_error", "allocation/capacity failure role; body identity not established"),
        0x3d9e820: ("concat", "Vec slice concat; target helper already registered separately; not equal in this build"),
        0x3d54580: ("drop_in_place", "two Vec cleanup; separately registered; no new helper credit"),
        0x63f0a50: ("_Unwind_Resume", "PLT resume boundary; LSDA identity not established"),
    }
    for c in calls:
        fragment, status = roles[int(c["target_destination"],16)]
        assert fragment in c["relocation"]["symbol"]
        c["binding_status"] = status
        if c["kind"] == "GOT slot":
            c["target_relocation"] = dynamic[int(c["target_destination"], 16)]
    controls = {}
    for label, t, s, rr in [
        ("target opcode flip", bytes([target[0]^1])+target[1:], source, rels),
        ("source opcode flip", target, bytes([source[0]^1])+source[1:], rels),
        ("truncated source", target, source[:-1], rels),
        ("shifted target", at(START+1,411), source, rels),
        ("missing relocation", target, source, rels[:-1]),
        ("wrong conditional successor", target, source[:23]+bytes([source[23]^1])+source[24:], rels),
    ]:
        try:
            compare(t, s, rr)
        except (AssertionError, KeyError):
            controls[label] = "rejected"
        else:
            raise AssertionError(("control accepted", label))
    # Authored Rust only: run tests with the normal test allocator.
    test_path = ROOT / "work/worker44/candidate-tests"
    run(["rustc", "+1.95.0", "--edition=2024", "--test", HERE/"candidate.rs", "-o", test_path])
    tests = run([test_path, "--test-threads=1"])
    write = "--write" in sys.argv
    if write:
        (HERE/"rust-tests.txt").write_text(tests.rstrip()+"\n", encoding="utf-8")
        (HERE/"source-body.bin").write_bytes(source)
    else:
        assert (HERE/"source-body.bin").read_bytes() == source
    asm = lambda b, base: "\n".join(f"{i.address:#x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}".rstrip() for i in CS.disasm(b,base))+"\n"
    if write:
        (HERE/"target.asm").write_text(asm(target,START), encoding="utf-8")
        (HERE/"source.asm").write_text(asm(source,0), encoding="utf-8")
    else:
        assert (HERE/"target.asm").read_text(encoding="utf-8") == asm(target,START)
        assert (HERE/"source.asm").read_text(encoding="utf-8") == asm(source,0)
    doc = dict(target_sha256=DIGEST, source_revision="ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf",
               compiler=run(["rustc","+1.95.0","-vV"]).strip(), capstone=capstone.__version__, pyelftools=elftools.__version__,
               build_flags=["--edition=2024","--crate-type=bin","--crate-name=storage_key_probe",
                            "-Copt-level=3","-Coverflow-checks=yes","-Clto=thin",
                            "-Ccodegen-units=1","-Csave-temps","--extern jem_shim=<build>/libjem_shim.rlib"],
               target_start=hex(START), target_end=hex(END), target_fde=fs[0],
               failure_helper=dict(start="0x141e264",end="0x141e279",bytes=failure.hex(),
                                   observation="no return instruction; calls two external failure handlers",
                                   limitation="noreturn convention assumed; transitive handlers not proved"),
               caller_va="0x3d48716", caller_bytes=caller.bytes.hex(),
               source_symbol=name, source_length=len(source), target_length=len(target),
               source_sha256=sha(source), target_body_sha256=sha(target),
               source_file_sha256=sha((HERE/"candidate.rs").read_bytes()),
               reused_shim_sha256=sha(SHIM.read_bytes()),
               whole_body_comparison="extent-mismatch; no aligned-byte score or identity credit",
               placement_map=[[0,0,21],[27,34,280],[307,23,11],[318,314,97]],
               placement_map_fields=["source_offset","target_offset","byte_count"],
               conditional_difference="source js rel32 at 21; target jns rel8 at 21; successors exchanged",
               mapped_instruction_count=count, instruction_checks="all instructions covered exactly once",
               calls=calls, local_branches=branches, controls=controls,
               double_build="identical full function bytes, relocation records and symbol",
               masks="only compiler RELA 4-byte fields and verified local branch displacements",
               unresolved=["allocator implementation identity", "concat helper identity in this build",
                           "unwind/LSDA identity", "runtime prefix", "whole ELF"])
    if write:
        (HERE/"comparison.json").write_text(json.dumps(doc,indent=2)+"\n", encoding="utf-8")
    else:
        assert json.loads((HERE/"comparison.json").read_text(encoding="utf-8")) == doc
    print(json.dumps({k:doc[k] for k in ("source_length","target_length","mapped_instruction_count","whole_body_comparison","double_build","controls")},indent=2))

if __name__ == "__main__":
    main()
