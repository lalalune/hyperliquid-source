#!/usr/bin/env python3
"""RE-004 #3908. Static #115 checks and an offline Rust differential."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

crate = Path("src/node115-assets-l1map-key-chain")
scratch = tempfile.TemporaryDirectory(dir="work", prefix="assets100-")
build = Path(scratch.name).resolve()
version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
assert "host: x86_64-unknown-linux-gnu" in version and version.startswith("rustc 1.95.0 ")
print(version.splitlines()[0], "capstone", capstone.__version__)
env = dict(os.environ, CARGO_TARGET_DIR=str(build),
           RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings")
blob = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(blob).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
elf = ELFFile(io.BytesIO(blob))
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
windows = {w["start"]: w for w in json.loads(
    Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]}
hdr = elf.get_section_by_name(".eh_frame_hdr")
h = hdr.data()
assert h[:4] == bytes([1, 27, 3, 59])
table = {hdr["sh_addr"] + a: hdr["sh_addr"] + b
         for a, b in struct.iter_unpack("<ii", h[12:])}
assert len(table) == struct.unpack_from("<I", h, 8)[0]


def read(addr, size):
    off, = elf.address_offsets(addr, size)
    return blob[off:off + size]


def body(addr, label=None):
    fde = table[addr]
    length, cie, delta, size = struct.unpack("<IIiI", read(fde, 16))
    assert 12 <= length < 0xffffffff and cie and fde + 8 + delta == addr
    data = read(addr, size)
    if label:
        w = windows[addr]
        assert w["raw_equal"] and label in w["label"]
        assert hashlib.sha256(data).hexdigest() == w["target_body_sha256"]
    return data


def cargo(manifest, *args, stdin=""):
    return subprocess.check_output(
        ["cargo", "+1.95.0", *args, "-j2", "--locked", "--offline", "--quiet",
         "--release", "--manifest-path", str(manifest / "Cargo.toml")],
        env=env, input=stdin, text=True)


def compiled():
    cargo(crate, "build", "--bin", "recon")
    matches = []
    tree_sizes = set()
    for path in sorted((build / "release/deps").glob("recon-*.assets_key_chain-*.rcgu.o")):
        with path.open("rb") as f:
            obj = ELFFile(f)
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if "3V40" in sym.name and "4next" in sym.name and "5btree3map" in sym.name and sym["st_size"]:
                    if "8Iterator4next" in sym.name and "4Rows" not in sym.name:
                        tree_sizes.add(sym["st_size"])
                if "4ck_b" not in sym.name or "SpecFromIterNested" not in sym.name:
                    continue
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                sec = obj.get_section(sym["st_shndx"])
                assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
                rel = obj.get_section_by_name(".rela" + sec.name)
                names = obj.get_section(rel["sh_link"])
                fields = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                           names.get_symbol(r["r_info_sym"]).name) for r in rel.iter_relocations()]
                matches.append((sec.data(), sorted(fields)))
    print("V40 tree next sizes", sorted(tree_sizes), "target 535")
    code, fields = matches[0]
    assert all(m == matches[0] for m in matches) and len(fields) == 11
    print("ck_b SpecFromIterNested", len(code), code.hex())
    for row in fields:
        print("RELA", *row)
    return code, fields


def imports():
    # Select by independent exact registered bodies, then reverse dynamic relocations.
    labels = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30,
              "handle_error": 0x141e264}
    for name, addr in labels.items():
        body(addr, name)
    got = elf.get_section_by_name(".got")
    slots = {}
    for slot, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if not got["sh_addr"] <= slot < got["sh_addr"] + got.data_size:
            continue
        if info == 8 and add in labels.values():
            name, = [k for k, v in labels.items() if v == add]
        elif info & 0xffffffff == 6 and elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name == "memcpy":
            name = "memcpy"
        else:
            continue
        assert name not in slots
        slots[name] = slot
    assert len(slots) == 4
    plt = elf.get_section_by_name(".plt")
    rel = elf.get_section_by_name(".rela.plt")
    for i, r in enumerate(rel.iter_relocations()):
        if obj_name := elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"]).name:
            if obj_name != "_Unwind_Resume":
                continue
            addr = plt["sh_addr"] + 16 * (i + 1)
            assert read(addr, 2) == b"\xff\x25"
            assert addr + 6 + struct.unpack("<i", read(addr + 2, 4))[0] == r["r_offset"]
            slots[obj_name] = addr
    assert len(slots) == 5
    print("imports", " ".join(f"{k}={v:#x}" for k, v in sorted(slots.items())))
    return slots


def compare(addr, code, fields, slots, extend):
    # The two direct helper destinations come from a separate calling function.
    peer = body(extend)
    assert len(peer) == 292
    calls = [i.operands[0].imm for i in cs.disasm(peer, extend) if i.mnemonic == "call"]
    reserve, tree = calls
    assert len(body(tree, "Iterator>::next")) == 535
    assert len(body(reserve, "do_reserve_and_handle")) == 142
    target = body(addr)
    assert len(target) == len(code) == 1418
    diff = {i for i, (a, b) in enumerate(zip(code, target)) if a != b}
    covered = set()
    for off, kind, add, name in fields:
        if "4next" in name and "5btree" in name:
            dest = tree
        elif "do_reserve_and_handle" in name:
            dest = reserve
        else:
            dest = slots["handle_error" if name.endswith("handle_error") else name]
        assert add == -4 and kind == (4 if dest in (tree, reserve, slots["_Unwind_Resume"]) else 9)
        assert code[off-1:off] == b"\xe8" if kind == 4 else code[off-2:off] == b"\xff\x15"
        assert code[off:off+4] == bytes(4)
        # Check the signed ELF equation directly. Never modify either image.
        if struct.unpack_from("<i", target, off)[0] != dest + add - (addr + off):
            raise ValueError(f"relocation mismatch {addr:#x}+{off}")
        covered.update(range(off, off + 4))
    assert len(covered) == 44 and diff <= covered
    print(f"{addr:#x} peer={extend:#x} reserve={reserve:#x} tree={tree:#x}",
          f"raw_diff={len(diff)} nonfield_diff={len(diff-covered)} fields=11/11")


def caller(start, extent, entry, tail, reject, iterator, collect, extend, slots):
    data = body(start)
    assert len(data) == extent and start not in windows
    assert windows[collect]["component"] == "assets"
    it = body(iterator, "L1Map")
    assert len(it) == 191
    it_ops = [(i.mnemonic, i.op_str) for i in cs.disasm(it, iterator)]
    for reg in ["r8", "rdx"]:
        assert ("mov", reg + ", qword ptr [rsi + 0x18]") in it_ops
    ins = {i.address: i for i in cs.disasm(data, start)}
    print(f"FDE {start:#x}..{start+extent:#x}")
    limits = []
    for lo, hi, dest in [(entry, entry+0x170, 0xf0), (tail, tail+0xcc, 0x250)]:
        copies = [i.op_str for a, i in ins.items() if lo <= a < hi and "xmm" in i.op_str]
        for j in range(4):
            assert f"xmm{j}, xmmword ptr [rsp + {0x70+16*j:#x}]" in copies
            assert f"xmmword ptr [rsp + {dest+16*j:#x}], xmm{j}" in copies

    def segment(a, end):
        while a < end:
            i = ins[a]
            a += i.size
            if i.mnemonic == "cmp" and i.op_str.endswith(", 0x2710"):
                limits.append(i.operands[1].imm)
            if i.mnemonic.startswith("j") or i.mnemonic in ("cmp", "call"):
                print(f"{i.address:x} {i.mnemonic} {i.op_str}")
            if i.mnemonic.startswith("mov") and ("xmm" in i.op_str or
                    "eax" in i.op_str or i.op_str.endswith(", 1")):
                continue
            if i.mnemonic == "call" and "rip" in i.op_str:
                assert a + i.disp == slots["_rjem_sdallocx"]
                yield "free"
            else:
                yield i.mnemonic + " " + i.op_str.replace("qword ptr ", "")
        assert a == end

    cleanup = tail + 0xcc
    done = tail + 0xf6
    # Check all control transfers in both slices, including both cleanup paths.
    prefix = list(segment(entry, entry + 0x170))
    assert prefix == [
        "cmp r13d, 0x1a2", f"jne {entry+0x170:#x}",
        "mov rax, [rsp + 0x10]", "lea r15, [rax + 8]", "cmp [rax + 0x20], 0x2710",
        f"ja {reject:#x}", "mov rax, [rsp + 0x78]", "mov [rsp + 0x308], rax",
        "lea rdi, [rsp + 0x70]", "mov rsi, r15", f"call {iterator:#x}",
        "mov rax, [rsp + 0x10]", "lea r15, [rax + 0x28]", "cmp [rax + 0x40], 0x2710",
        f"ja {reject:#x}", "lea rdi, [rsp + 0x138]", "mov rsi, r15", f"call {iterator:#x}",
        "mov rax, [rsp + 0xb0]", "mov [rsp + 0x130], rax",
        "lea rdi, [rsp + 0x190]", "lea rsi, [rsp + 0xf0]", f"call {collect:#x}",
        "mov rax, [rsp + 0x10]", "mov rbx, [rax + 0x70]", "cmp rbx, 0x2710",
        f"jbe {tail:#x}", "lea r15, [rax + 0x60]", f"jmp {cleanup:#x}"], prefix
    loop = list(segment(tail, done+24))
    assert loop == [
        "test rbx, rbx", "movabs r14, 0x8000000000000000", f"je {done:#x}",
        "mov rax, [rsp + 0x10]", "mov r13, [rax + 0x68]", "cmp [r13 + 0x18], 0x2710",
        f"ja {cleanup:#x}", "shl rbx, 5", "add rbx, -0x20", "lea rbp, [rsp + 0x250]",
        "lea rdi, [rsp + 0x70]", "mov rsi, r13", f"call {iterator:#x}",
        "mov rax, [rsp + 0xb0]", "mov [rsp + 0x290], rax",
        "lea rdi, [rsp + 0x190]", "mov rsi, rbp", f"call {extend:#x}",
        "test rbx, rbx", f"je {done:#x}", "lea r15, [r13 + 0x20]", "add rbx, -0x20",
        "cmp [r13 + 0x38], 0x2710", "mov r13, r15", f"jbe {tail+0x3a:#x}",
        "add r15, -0x20", "mov rsi, [rsp + 0x190]", "test rsi, rsi", f"je {reject:#x}",
        "mov rdi, [rsp + 0x198]", "shl rsi, 3", "xor edx, edx", "free", f"jmp {reject:#x}",
        "mov r15, [rsp + 0x190]", "mov r13, [rsp + 0x198]", "mov rax, [rsp + 0x1a0]"], loop
    assert ins[reject].mnemonic == "mov" and ins[reject].op_str == "r13w, 0x158"
    assert ins[reject+5].mnemonic == "jmp"
    out = ins[reject+5].operands[0].imm
    assert ins[out+0x75].op_str == "word ptr [rcx + 0x10], r13w"
    assert ins[out+0x91].op_str == "byte ptr [rcx], 0xf"
    for a, i in ins.items():
        if out <= a <= out+0x91:
            assert i.mnemonic.startswith("mov") and "r13" not in i.op_str.split(",")[0]
    print(f"{reject:x} {ins[reject].op_str} stores {out+0x75:x} {out+0x91:x}")
    assert len(limits) == 5
    return limits, (ins[out+0x91].operands[1].imm, ins[reject].operands[1].imm)


def differential(limits, error):
    cases = [(0,0,0,0,0), (3,4,1,2,0), (2,2,4,4,3), (10000,10000,2,10000,10000)]
    for n in [9999, 10000, 10001]:
        cases.extend([(n,2,0,0,0), (2,n,0,0,0), (2,3,n,1,2),
                      (0,0,1,n,0), (1,2,3,3,n)])
    stdin = "".join(" ".join(map(str, c)) + "\n" for c in cases)
    results = cargo(crate / "l", "run", "--example", "guarded_keys", stdin=stdin)
    for case, got in zip(cases, results.splitlines(), strict=True):
        a, b, count, first, last = case
        if any(n > limit for n, limit in zip(case, limits)):
            expected = "exit %d %d" % error
        else:
            expected = f"continue {a+b+first+last}"
        assert got == expected, (case, got, expected)
        print(*case, "=>", got)


slots = imports()
code, fields = compiled()
proofs = []
for row in [
    (0x2c47660, 23689, 0x2c47d4d, 0x2c481ca, 0x2c479a3, 0x2d55b30, 0x22b2a70, 0x2317530),
    (0x55aca20, 23803, 0x55ad10c, 0x55ad58a, 0x55acd63, 0x4da3a70, 0x5aca580, 0x5b2bee0),
    (0x55b2720, 23803, 0x55b2e0c, 0x55b328a, 0x55b2a63, 0x4da3a70, 0x5aca580, 0x5b2bee0),
]:
    proofs.append(caller(*row, slots))
assert proofs[0] == proofs[1] == proofs[2]
for addr, peer, wrong in [(0x22b2a70, 0x2317530, 0x5b2bee0), (0x5aca580, 0x5b2bee0, 0x2317530)]:
    compare(addr, code, fields, slots, peer)
    try:
        compare(addr, code, fields, slots, wrong)
    except ValueError as e:
        assert str(e) == f"relocation mismatch {addr:#x}+43"
        print("rejected swapped peer:", e)
    else:
        raise AssertionError("wrong helper accepted")
# Corrupt the decoded ELF symbol binding of malloc to another real GOT import.
bad = [(o, k, a, "memcpy" if n == "_rjem_malloc" else n) for o, k, a, n in fields]
try:
    compare(0x22b2a70, code, bad, slots, 0x2317530)
except ValueError as e:
    assert str(e) == "relocation mismatch 0x22b2a70+594"
    print("rejected corrupt RELA:", e)
else:
    raise AssertionError("bad RELA accepted")
differential(*proofs[0])
scratch.cleanup()
