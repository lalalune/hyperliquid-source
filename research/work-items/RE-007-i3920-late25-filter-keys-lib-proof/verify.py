"""RE-007 #3920. Static Linux #115 evidence and native library tests only."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = Path("src/node115-dex-registry-l1map-filter-keys")
CHAINS = [
    (0x2a88af0, 0x2a84e60, 0x22b2120, 0x280, 0x550),
    (0x5588d90, 0x5582180, 0x5aca0f0, 0x228, 0x490),
    (0x5588f30, 0x5585290, 0x5aca0f0, 0x228, 0x490),
]
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True


def digest(buf):
    return hashlib.sha256(buf).hexdigest()


def bodies():
    wanted = {x for row in CHAINS for x in row[:3]} | {0x4556410, 0x35bf460}
    result = {}
    with open("artifacts/node/115/hl-node", "rb") as f:
        h = hashlib.sha256()
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
        assert h.hexdigest() == SHA
        print("node115", SHA)
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_X86_64"
        text = elf.get_section_by_name(".text")
        eh = elf.get_section_by_name(".eh_frame")
        with open("work/index/node-115-fde.tsv") as index:
            next(index)
            for line in index:
                start, end, size, section, addr, cie, *_ = line.split()
                va = int(start, 16)
                if va not in wanted:
                    continue
                p = int(addr, 16)
                f.seek(eh["sh_offset"] + p - eh["sh_addr"])
                length, back, rel, span = struct.unpack("<IIiI", f.read(16))
                assert length >= 12 and p + 4 - back == int(cie, 16)
                assert p + 8 + rel == va and va + span == int(end, 16)
                assert section == ".text" and span == int(size)
                f.seek(text["sh_offset"] + va - text["sh_addr"])
                result[va] = f.read(span)
    assert set(result) == wanted
    return result


def decode(va, raw):
    ins = {i.address: i for i in decoder.disasm(raw, va)}
    assert sum(i.size for i in ins.values()) == len(raw)
    return ins


def check(ins, pc, sequence, log=True):
    for expected in sequence.split(";"):
        i = ins[pc]
        actual = (i.mnemonic + " " + i.op_str).strip()
        assert actual == expected, (hex(pc), actual, expected)
        if log:
            print(f"{pc:x} {i.bytes.hex()} {actual}")
        pc += i.size
    return pc


def chain(data, w, c, target, out, it):
    a = decode(w, data[w])
    check(a, w+0x1c, "mov r15, rdx;mov r13, rsi;mov rbp, rdi;"
          f"movzx r12d, byte ptr [rsp + 0x130];test r12b, r12b;je {w+0x8f:#x};"
          "lea rdi, [rbp + 0x6c8];mov qword ptr [rsp + 0x80], r15;"
          f"xor eax, eax;cmp rax, qword ptr [rdi];jno {w+0x7d:#x};"
          f"mov rsi, qword ptr [rbp + 0x6d0];test rsi, rsi;je {w+0x8f:#x};"
          "mov rdx, qword ptr [rbp + 0x6d8];lea rdi, [rsp + 0x10];lea rcx, [rsp + 0x80];"
          f"call 0x35bf460;cmp byte ptr [rsp + 0x10], 0;jne {w+0x8f:#x};"
          f"mov r8d, 1;jmp {w+0x92:#x};lea rsi, [rsp + 0x80];call 0x4556410;"
          f"test rax, rax;je {w+0x75:#x};xor r8d, r8d;lea rdi, [rsp + 0x10];"
          f"mov rsi, rbp;mov rdx, r13;xor ecx, ecx;mov r9, r15;call {c:#x}", False)
    for off in (0x31, 0x47, 0x69, 0x73, 0x75, 0x85, 0x8d, 0x8f, 0x9f, 0xa2):
        i = a[w+off]
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    b = decode(c, data[c])
    base = c + (2 if out == 0x228 else 0)
    check(b, base+0x18, "mov r13, rsi")
    check(b, base+0x32, f"cmp r8, 1;jne {base+0x74:#x};mov rax, qword ptr [r13 + 0x6c8]")
    check(b, base+0x74, "mov rbx, r9;mov edi, 8")
    alloc = b[base+0x7c]
    assert alloc.bytes[:2] == b"\xff\x15" and alloc.address + 6 + alloc.disp == 0x64df480
    check(b, base+0x82, "test rax, rax")
    assert b[base+0x85].mnemonic == "je"
    check(b, base+0x8b, "mov qword ptr [rax], rbx;"
          f"mov qword ptr [rsp + {out:#x}], 1;mov qword ptr [rsp + {out+8:#x}], rax;"
          f"mov qword ptr [rsp + {out+16:#x}], 1;jmp {base+0x17c:#x}")
    sentinel = "rbp" if base == c else "r12"
    check(b, base+0x23, f"movabs {sentinel}, 0x8000000000000000")
    check(b, base+0x3f, f"cmp rax, {sentinel};jne {base+0xb3:#x};"
          "mov rax, qword ptr [r13 + 0x6d0];xor ecx, ecx;mov rsi, rax;"
          f"test rax, rax;setne dil;je {base+0x60:#x};mov rsi, qword ptr [r13 + 0x6e0];"
          "mov rdx, qword ptr [r13 + 0x6d8];mov cl, dil;xor edi, edi;mov r8, rcx;"
          f"jmp {base+0x11b:#x}", False)
    check(b, base+0xb3, f"mov rdx, qword ptr [r13 + 0x6e0];test rdx, rdx;je {base+0xea:#x};"
          "mov rcx, qword ptr [r13 + 0x6d8];xor esi, esi;cmp rcx, rax;cmovae rsi, rax;"
          "sub rcx, rsi;mov rdi, rax;sub rdi, rcx;mov rsi, rdx;sub rsi, rdi;"
          f"ja {base+0xf0:#x};add rdx, rcx;xor esi, esi;mov rax, rdx;jmp {base+0xf0:#x};"
          "xor ecx, ecx;xor eax, eax;xor esi, esi", False)
    check(b, base+0xf0, "mov rdx, qword ptr [r13 + 0x6d0];imul rdi, rcx, 0xb8;"
          "add rdi, rdx;imul rax, rax, 0xb8;add rax, rdx;imul rcx, rsi, 0xb8;"
          f"add rcx, rdx;mov r8d, 2;mov qword ptr [rsp + {it:#x}], r8", False)
    pc = base+0x11b
    for n, reg in enumerate(["r8", "rdi", "rax", "rdx", "rcx", "0", "rax", "rdx", "rsi"]):
        pc = check(b, pc, f"mov qword ptr [rsp + {it+8*n:#x}], {reg}", False)
    assert pc == base+0x167
    check(b, base+0x167, f"lea rdi, [rsp + {out:#x}];lea rsi, [rsp + {it:#x}];call {target:#x}")


def compare(data):
    shard = Path("research/byte-windows/dex-registry-l1map-filter-keys.json")
    windows = json.loads(shard.read_text())["windows"]
    assert [w["start"] for w in windows] == [0x22b2120, 0x5aca0f0]
    for window in windows:
        va = window["start"]
        node = data[va]
        src = window["source"]
        offset = src["offset"]
        built = Path(src["path"]).read_bytes()[offset:offset+src["length"]]
        assert len(node) == len(built) == 813
        assert digest(node) == window["target_body_sha256"]
        assert digest(built) == src["body_sha256"]
        diff = [i for i, (x, y) in enumerate(zip(node, built)) if x != y]
        print(f"{va:x} target={digest(node)} candidate={digest(built)} raw_equal={813-len(diff)}/813")
        print("raw_offsets", *diff)
        ins = decode(va, node)
        for off, disp, dest in [(0x9d, 0x48, 0x11b), (0xe2, 0x50, 0x11b),
                                (0x211, 0x48, 0x286), (0x248, 0x50, 0x286)]:
            move = "mov rdx, rsi;" if disp == 0x50 else ""
            check(ins, va+off, f"cmp qword ptr [rdx + {disp:#x}], 0;{move}jne {va+dest:#x}")
            check(ins, va+dest, "mov r12, qword ptr [rax]")


def main():
    data = bodies()
    compare(data)
    tree = decode(0x35bf460, data[0x35bf460])
    check(tree, 0x35bf460, "mov rax, rdi;mov rcx, qword ptr [rcx];movzx r8d, word ptr [rsi + 0x7f2]")
    check(tree, 0x35bf485, "cmp rcx, qword ptr [rsi + rdi*8 + 0x7a0];seta r10b;sbb r10b, 0")
    check(tree, 0x35bf49c, "cmp r10b, 1;je 0x35bf480;movzx r8d, r10b;test r8d, r8d;"
          "je 0x35bf4d9;mov r8, rdx;sub r8, 1;jae 0x35bf4cc;jmp 0x35bf4eb")
    check(tree, 0x35bf4d9, "xor ecx, ecx")
    check(tree, 0x35bf4e7, "mov qword ptr [rax], rcx;ret;mov ecx, 1;jmp 0x35bf4db")
    ring = decode(0x4556410, data[0x4556410])
    check(ring, 0x455643f, "mov rcx, qword ptr [rdi + 8];mov r10, qword ptr [rcx];"
          "mov rdi, qword ptr [rsi];cmp r10, rdi;seta al;sbb al, 0;movzx eax, al;"
          "test al, al;je 0x455652c")
    check(ring, 0x455647c, "imul r10, rsi, 0xb8;cmp qword ptr [rcx + r10], rdi;cmova rsi, rax")
    check(ring, 0x45564cf, "mov eax, 1;test rdx, rdx;je 0x4556541;mov rsi, qword ptr [rsi]")
    check(ring, 0x45564a8, "xor eax, eax;cmp r10, rdi;setne al;add rdx, rsi;ret")
    check(ring, 0x4556514, "imul rdx, rdi, 0xb8;cmp qword ptr [rcx + rdx], rsi;jne 0x4556525;xor eax, eax")
    for row in CHAINS:
        chain(data, *row)
        w = row[0]
        damaged = bytearray(data[w])
        damaged[0x8d] ^= 1
        try:
            chain({**data, w: damaged}, *row)
        except AssertionError as err:
            assert err.args[0][0] == hex(w+0x8d)
            print(f"{w+0x8d:x} inverted ring hit branch rejected")
        else:
            raise AssertionError("corruption accepted")
    cmd = ["cargo", "+1.95.0", "test", "--locked", "--offline", "-j1",
           "--manifest-path", str(CRATE / "Cargo.toml"), "-p", "dex_registry_filter_keys"]
    print(" ".join(cmd))
    run = subprocess.run(cmd, env=dict(os.environ, CARGO_TARGET_DIR=str(Path("work/late25-build").absolute())),
                         stdout=subprocess.PIPE, text=True, check=True)
    passed = sorted(re.findall(r"^test (keys::tests::\w+) \.\.\. ok$", run.stdout, re.M))
    assert passed == ["keys::tests::empty_and_multilevel_tree",
                      "keys::tests::every_ring_split_preserves_first_hit_and_tail",
                      "keys::tests::membership_precedes_filter"]
    for name in passed:
        print(name, "ok")


if __name__ == "__main__":
    main()
