"""RE-007 #3920. Run from the repository root. No captured code is run."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = Path("src/node115-dex-registry-l1map-filter-keys")
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def code(raw, start):
    result = list(MD.disasm(raw, start))
    assert sum(i.size for i in result) == len(raw)
    return result


def asm(i):
    return (i.mnemonic + " " + i.op_str).strip()


def read(elf, section, va, size):
    s = elf.get_section_by_name(section)
    off = va - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - size
    elf.stream.seek(s["sh_offset"] + off)
    return elf.stream.read(size)


def body(elf, fde, start, end):
    # Shared zPLR CIE with pcrel sdata4 initial location.
    length, back, delta, size = struct.unpack("<IIiI", read(elf, ".eh_frame", fde, 16))
    assert length >= 12 and fde + 4 - back == 0x103d604
    assert fde + 8 + delta == start and start + size == end
    return read(elf, ".text", start, size)


def caller(raw, start, site, dest, out, arg):
    ins = code(raw, start)
    at = {i.address: j for j, i in enumerate(ins)}
    lines = list(map(asm, ins))
    j = at[site]
    join = site + ins[j].size
    assert lines[j-2:j+1] == [
        f"lea rdi, [rsp + {out:#x}]", f"lea rsi, [rsp + {arg:#x}]", f"call {dest:#x}"]
    assert sum(s == f"call {dest:#x}" for s in lines) == 1
    k, = [n for n in range(20) if lines[n].startswith("cmp r8, ")]
    assert lines[k] == "cmp r8, 1", "selector mismatch"
    assert "mov r13, rsi" in lines[:k] and lines[k+1].startswith("jne ")
    b = at[ins[k+1].operands[0].imm]
    assert lines[k+2] == "mov rax, qword ptr [r13 + 0x6c8]"
    sentinel = "rbp" if start == 0x2a84e60 else "r12"
    assert f"movabs {sentinel}, 0x8000000000000000" in lines[:k]
    assert lines[k+3:k+5] == [f"cmp rax, {sentinel}", f"jne {ins[b+10].address:#x}"]
    assert lines[b-1] == f"jmp {ins[j-11].address:#x}"
    assert lines[b:b+2] == ["mov rbx, r9", "mov edi, 8"]
    alloc = ins[b+2]
    assert alloc.mnemonic == "call" and alloc.address + alloc.size + alloc.disp == 0x64df480
    assert lines[b+3] == "test rax, rax" and ins[b+4].mnemonic == "je"
    assert at[ins[b+4].operands[0].imm] > j
    assert lines[b+5:b+10] == [
        "mov qword ptr [rax], rbx", f"mov qword ptr [rsp + {out:#x}], 1",
        f"mov qword ptr [rsp + {out+8:#x}], rax",
        f"mov qword ptr [rsp + {out+16:#x}], 1", f"jmp {join:#x}"]
    assert lines[b+10] == "mov rdx, qword ptr [r13 + 0x6e0]"
    assert lines[j-19:j-11] == [
        "mov rdx, qword ptr [r13 + 0x6d0]", "imul rdi, rcx, 0xb8", "add rdi, rdx",
        "imul rax, rax, 0xb8", "add rax, rdx", "imul rcx, rsi, 0xb8", "add rcx, rdx",
        "mov r8d, 2"]
    regs = ["r8", "rdi", "rax", "rdx", "rcx", "0", "rax", "rdx", "rsi"]
    assert lines[j-11:j-2] == [f"mov qword ptr [rsp + {arg+8*n:#x}], {r}"
                               for n, r in enumerate(regs)]
    return ins[k], ins[b], join


def candidate(elf, w, fde):
    src = w["source"]
    p = src["offset"]
    built = Path(src["path"]).read_bytes()[p:p+src["length"]]
    start = w["start"]
    target = body(elf, fde, start, w["end"])
    assert len(target) == len(built) == 813
    assert sha(target) == w["target_body_sha256"] and sha(built) == src["body_sha256"]
    record = json.loads(Path(w["evidence"]).read_text())["records"][w["relocations"]["pointer"][1]]
    assert record["start"] == start and record["source_body_sha256"] == sha(built)
    assert record["target_body_sha256"] == sha(target)
    mask = set()
    for r in record["relocations"]:
        a = r["offset"]
        assert r["width"] == 4
        assert start + a + 4 + struct.unpack_from("<i", target, a)[0] == int(r["resolved"], 16)
        mask.update(range(a, a+4))
    diff = {n for n, (x, y) in enumerate(zip(target, built)) if x != y}
    assert len(mask) == 28 and len(diff - mask) == 61
    for raw, empty in ((built, 0xb0), (target, 0xb4)):
        ins = code(raw, start)
        lines = list(map(asm, ins))
        at = {i.address-start: j for j, i in enumerate(ins)}
        assert lines[at[0x6c]] == f"je {start+0xa9:#x}"
        assert lines[at[0x10d]] == f"je {start+empty:#x}"
        extra = ["lea rdx, [rax + 8]"] if empty == 0xb4 else []
        assert lines[at[0xa9]:at[empty]] == [
            "xor eax, eax", *extra, "test rax, rax", f"jne {start+0x9d:#x}"]
        assert lines[at[empty]:at[empty]+4] == [
            "mov qword ptr [rbx], 0", "mov qword ptr [rbx + 8], 8",
            "mov qword ptr [rbx + 0x10], 0", f"jmp {start+0x2e3:#x}"]
        assert lines[at[0x2e3]] == "mov rax, rbx"
        assert lines[7:13] == ["mov r15, rsi", "mov rbx, rdi", "lea r14, [rsi + 8]",
                               "lea r12, [rsi + 0x18]", "mov rax, qword ptr [rsi]", "cmp rax, 2"]
        assert "cmp qword ptr [rdx + 0x48], 0" in lines
    print("exhausted +0xa9 -> target +0xb4 (extra lea), candidate +0xb0 -> [0,8,0] -> +0x2e3")
    print(f"{start:#x} target={sha(target)} candidate={sha(built)}")
    print(f"equal={813-len(diff)}/813 relocation_fields={len(mask)}B residual={len(diff-mask)} "
          f"first_residual=+{min(diff-mask):#x}")


def rust_probe(tmp):
    # Compile the actual two modules without the unrelated serialization harness.
    lib = tmp / "lib.rs"
    lib.write_text("use std::hint::black_box;\n" + "".join(
        f'#[path="{(CRATE / "l/src" / (m+".rs")).resolve()}"] pub mod {m};\n'
        for m in ("l1map", "keys")))
    base = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
            "--out-dir", str(tmp)]
    flags = base + ["--target", "x86_64-unknown-linux-gnu"]
    env = dict(os.environ, TMPDIR=str(tmp.resolve()))
    subprocess.run(flags + ["--crate-name", "dex_registry_filter_keys", "--crate-type", "rlib",
                            str(lib)], env=env, check=True)
    subprocess.run(flags + ["--extern", f"dex_registry_filter_keys={tmp}/libdex_registry_filter_keys.rlib",
                            "--crate-type", "lib", "--emit=obj", str(CRATE / "b/src/selection.rs")],
                   env=env, check=True)
    with (tmp / "selection.o").open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        sym, = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                and "select_keys" in s.name]
        sec = elf.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"]
        ins = code(sec.data(), 0)
        lines = list(map(asm, ins))
        rel = elf.get_section_by_name(".rela" + sec.name)
        refs = {r["r_offset"]: syms.get_symbol(r["r_info_sym"]).name for r in rel.iter_relocations()}
        assert lines[3:7] == ["mov rbx, rdi", "cmp rdx, 1", "jne 0x18", "mov rdi, rbx"]
        assert ins[7].mnemonic == "call" and "filtered_keys" in refs[ins[7].address + 2]
        assert lines[8:10] == ["jmp 0x4c", "mov r14, rcx"] and ins[9].address == 0x18
        assert lines[11:13] == ["mov edi, 8", "mov esi, 8"]
        assert ins[13].mnemonic == "call" and "__rust_alloc" in refs[ins[13].address + 2]
        assert lines[16:21] == ["mov qword ptr [rax], r14", "mov qword ptr [rbx], 1",
                                "mov qword ptr [rbx + 8], rax", "mov qword ptr [rbx + 0x10], 1",
                                "mov rax, rbx"]
        assert ins[20].address == 0x4c
        print(f"rustc 1.95.0 x86_64 select_keys STT_FUNC={sym['st_size']}B "
              "cmp rdx,1 -> filtered_keys | +0x18 singleton(rcx) -> +0x4c")

    # Native execution is limited to our independently compiled Rust tests.
    subprocess.run(base + ["--crate-name", "dex_registry_filter_keys", "--crate-type", "rlib",
                           str(lib)], env=env, check=True)
    subprocess.run(base + ["--extern", f"dex_registry_filter_keys={tmp}/libdex_registry_filter_keys.rlib",
                           "--test", str(CRATE / "b/src/selection.rs")], env=env, check=True)
    tests = subprocess.check_output([str(tmp / "selection"), "--test-threads=1"], text=True, env=env)
    assert "3 passed; 0 failed" in tests
    print("native Rust: 3 passed (singleton bypass, tree, wrapped ring)")


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    with open("artifacts/node/115/hl-node", "rb") as f:
        assert sha(f.read()) == SHA
        print("RE-007 #3920 node115", SHA)
        elf = ELFFile(f)
        cie = read(elf, ".eh_frame", 0x103d604, 25)
        assert cie[8:14] == b"\x01zPLR\0" and cie[24] == 0x1b
        windows = json.loads(Path("research/byte-windows/dex-registry-l1map-filter-keys.json")
                             .read_text())["windows"]
        assert [w["start"] for w in windows] == [0x22b2120, 0x5aca0f0]
        for w in windows:
            candidate(elf, w, {0x22b2120: 0x10ead60, 0x5aca0f0: 0x13aea38}[w["start"]])
        for fde, start, end, site, dest, out, arg in [
            (0x116f448, 0x2a84e60, 0x2a8829e, 0x2a84fd7, 0x22b2120, 0x280, 0x550),
            (0x135a4f4, 0x5582180, 0x5585283, 0x55822f9, 0x5aca0f0, 0x228, 0x490),
            (0x135a778, 0x5585290, 0x5588393, 0x5585409, 0x5aca0f0, 0x228, 0x490),
        ]:
            raw = body(elf, fde, start, end)
            args = start, site, dest, out, arg
            cmp, bypass, join = caller(raw, *args)
            print(f"{start:#x} {cmp.address:#x}:{cmp.bytes.hex()} {asm(cmp)} "
                  f"jne {bypass.address:#x} singleton(r9) | {site:#x}->{dest:#x} "
                  f"rsp+{out:#x},rsp+{arg:#x} join={join:#x}")
            bad = bytearray(raw)
            bad[cmp.address - start + cmp.imm_offset] ^= 1
            try:
                caller(bytes(bad), *args)
            except AssertionError as exc:
                assert str(exc) == "selector mismatch"
            else:
                raise AssertionError("corrupt selector accepted")
        print("selector immediate 1->0 rejected at all three sites")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        rust_probe(Path(tmp))


if __name__ == "__main__":
    main()
