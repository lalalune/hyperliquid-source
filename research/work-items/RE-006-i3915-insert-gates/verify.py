"""RE-006 #3915. Compare two #115 insertion guard projections, without registration."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAP = "078e5d6b1a638c2642d48f4c360d5cdb114a634bb6e99f8783a0caa649743fdf"
CASES = [("wide", 0x5919780, 0x5568a80, 0x15a8, 0x5495680),
         ("narrow", 0x5919fc0, 0x5569000, 0xa38, 0x5495210)]
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, label):
    if not ok:
        raise ValueError(label)


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        shutil.copyfile(HERE / "gates.rs", d / "gates.rs")
        shutil.copyfile(ROOT / "src/node115-base/src/l1_map.rs", d / "l1_map.rs")
        check(digest((d / "l1_map.rs").read_bytes()) == MAP, "map")
        flags = ["rustc", "+1.95.0", "--edition", "2024"]
        subprocess.run(flags + ["--test", "gates.rs", "-o", "tests"], cwd=d, check=True)
        subprocess.run(["./tests", "--test-threads=1"], cwd=d, check=True, stdout=subprocess.PIPE)
        subprocess.run(flags + ["--crate-type", "rlib", "-Ccodegen-units=16", "-Copt-level=3",
            "-Coverflow-checks=yes", "-Crelocation-model=pie", "-Csave-temps",
            "-Cllvm-args=-inline-threshold=240", "gates.rs"], cwd=d, check=True)
        result = {}
        for p in d.glob("*.rcgu.o"):
            obj = ELFFile(io.BytesIO(p.read_bytes()))
            symbols = obj.get_section_by_name(".symtab")
            for name, *_ in CASES:
                s = obj.get_section_by_name(".text." + name)
                if not s:
                    continue
                sym, = symbols.get_symbol_by_name(name)
                check(name not in result and sym["st_info"]["type"] == "STT_FUNC"
                      and sym["st_value"] == 0 and sym["st_size"] == s.data_size == 496
                      and obj.get_section(sym["st_shndx"]).name == s.name, "symbol")
                rows = [[r["r_offset"], r["r_info_type"], r["r_addend"],
                         symbols.get_symbol(r["r_info_sym"]).name]
                        for r in obj.get_section_by_name(".rela" + s.name).iter_relocations()]
                check(len(rows) == 2 and rows[0] == [99, 9, -4, "memcmp"]
                      and rows[1][:3] == [290, 4, -4] and "binary_search_by" in rows[1][3],
                      "object RELA")
                result[name] = (s.data(), rows)
        return result


def decode(code, va):
    rows = {a-va: (m + " " + op).rstrip() for a, n, m, op in CS.disasm_lite(code, va)}
    check(sum(i.size for i in CS.disasm(code, va)) == len(code), "incomplete disassembly")
    return rows


def verify_sites(rows, expected):
    for i, text in expected.items():
        check(rows.get(i) == text, (hex(i), text, rows.get(i)))
    return {hex(i): rows[i] for i in sorted(expected)}


def evidence(node, objects):
    text = ELFFile(io.BytesIO(node)).get_section_by_name(".text")
    fdes = {r["start"]: r["end"] for r in fde_extents.eh_frame_records(node)[1]}

    def body(va):
        offset = va - text["sh_addr"]
        n = fdes[va] - va
        check(0 <= offset < offset+n <= text.data_size, "FDE outside text")
        pos = text["sh_offset"] + offset
        return node[pos:pos+n]

    result, output = {}, bytearray()
    for name, a, caller, m, helper in CASES:
        ref = body(a)
        raw, rows = objects[name]
        asm, local = decode(ref, a), decode(raw, 0)
        check(len(ref) == 2109 and len(asm) == 434 and helper in fdes
              and 0x57f3e50 in fdes and 0x58ec4f0 in fdes, "extents")
        check(decode(body(caller), caller)[0x271] == f"call {a:#x}", "caller")
        # Decode from function starts. Branch targets are within the same FDE.
        target = {
            0x1b: "cmp qword ptr [rsi + 0x110], rdx", 0x22: f"jne {a+0x141:#x}",
            0x141: "mov word ptr [rbx], 0x67", 0x38: f"lea rdi, [r9 + {m:#x}]",
            0x3f: f"mov rcx, qword ptr [r9 + {m+48:#x}]", 0x46: f"mov rbx, qword ptr [r9 + {m:#x}]",
            0x4d: f"mov rdx, qword ptr [r9 + {m+40:#x}]", 0x57: "neg rax",
            0x2b: "mov r15, rdx", 0x64: "mov qword ptr [rsp + 0x70], r15",
            0x258: "mov rbp, qword ptr [rsp + 0x70]", 0x69: "mov qword ptr [rsp + 8], rcx", 0x6e: "mov qword ptr [rsp + 0x78], rdx",
            0x73: f"jno {a+0x191:#x}", 0x79: f"mov r15, qword ptr [r14 + {m+8:#x}]",
            0x83: f"je {a+0x1fa:#x}", 0xa6: "lea rsi, [r15 + 0x60]",
            0xaa: "movzx eax, word ptr [r15 + 0x13e]", 0xd9: "mov edx, 0x14", 0xe2: "call r13",
            0x10e: f"je {a+0x1d7:#x}", 0x129: f"jb {a+0x1fa:#x}",
            0x134: "mov r15, qword ptr [r15 + rbp*8 + 0x140]",
            0x195: "call 0x57f3e50", 0x19c: f"jne {a+0x1fa:#x}",
            0x1a3: f"cmp rdx, qword ptr [rax + {m+24:#x}]", 0x1aa: f"jae {a+0x1fa:#x}",
            0x1b1: f"add rdx, qword ptr [rcx + {m+16:#x}]", 0x1bd: "cmovae rax, rbx",
            0x1c4: f"mov rax, qword ptr [rcx + {m+8:#x}]", 0x1cb: "shl rdx, 5",
            0x1d3: "add rbx, 0x18", 0x1d7: "cmp qword ptr [rbx], 9", 0x1db: f"jbe {a+0x1fa:#x}",
            0x1e2: "mov word ptr [rbx], 0xe0", 0x1fa: "mov rax, qword ptr [rsp + 0x78]",
            0x1ff: "cmp qword ptr [rsp + 8], rax", 0x204: f"jae {a+0x4b5:#x}",
            0x4ba: "mov word ptr [rbx], 0xdf", 0x20a: "movzx eax, byte ptr [r12 + 0xa0]",
            0x11: "mov qword ptr [rsp], r8", 0x15: "mov r12, rcx", 0x213: "mov rdx, qword ptr [rsp]",
            0x217: "mov ecx, dword ptr [rdx + 0x10]", 0x221: "movups xmm0, xmmword ptr [rdx]",
            0x21a: "mov dword ptr [rsp + 0x91], ecx", 0x224: "movups xmmword ptr [rsp + 0x81], xmm0",
            0x22c: "mov byte ptr [rsp + 0x95], al", 0x233: "mov byte ptr [rsp + 0x80], 2",
            0x23b: "lea rdi, [rsp + 0xc0]", 0x243: "lea rdx, [rsp + 0x80]", 0x253: f"call {helper:#x}",
            0x25d: "movabs rax, 0x8000000000000000", 0x267: "add rax, 0x1b",
            0x26b: "cmp qword ptr [rsp + 0xc0], rax", 0x273: f"jne {a+0x4d2:#x}",
            0x303: "call 0x58ec4f0", 0x4d2: "cmp rbp, 0x270f", 0x4de: f"ja {a+0x4e4:#x}",
            0x4e0: "mov eax, ebp", 0x4e2: f"jmp {a+0x4f6:#x}", 0x4e4: "mov eax, 0xffffffff",
            0x4e9: "cmp rbp, 0x5f45a5f", 0x4f0: f"jbe {a+0x766:#x}", 0x766: "add ebp, 0x186a0",
            0x76c: f"jmp {a+0x4e0:#x}", 0x4f6: "movups xmm0, xmmword ptr [rsp + 0xc0]",
            0x4fe: "movups xmm1, xmmword ptr [rsp + 0xd0]", 0x506: "movups xmmword ptr [rbx + 0x18], xmm1",
            0x50a: "movups xmmword ptr [rbx + 8], xmm0", 0x50e: "mov word ptr [rbx], 0xc8",
            0x513: "mov dword ptr [rbx + 4], eax",
        }
        projection = {
            0: "cmp qword ptr [rdi + 0x110], rsi", 7: "jne 0x108", 0x108: "mov word ptr [r9], 0x67",
            0x23: f"mov rbx, qword ptr [rcx + {m:#x}]", 0x2d: "neg rax", 0x35: "jno 0x111",
            0x3b: f"mov rbp, qword ptr [rcx + {m+8:#x}]", 0x45: "je 0x16e",
            0x67: "lea rsi, [rbp + 0x60]", 0x6b: "movzx eax, word ptr [rbp + 0x13e]",
            0x99: "mov edx, 0x14", 0xd0: "je 0x15f", 0xf4: "jb 0x16e",
            0xfb: "mov rbp, qword ptr [rbp + r15*8 + 0x140]",
            0x12e: "jne 0x16e", 0x130: f"cmp rdx, qword ptr [rcx + {m+24:#x}]",
            0x137: "jae 0x16e", 0x139: f"add rdx, qword ptr [rcx + {m+16:#x}]",
            0x145: "cmovae rax, rbx", 0x153: "shl rdx, 5", 0x15b: "add rbp, 0x18",
            0x15f: "cmp qword ptr [rbp], 9", 0x164: "jbe 0x16e", 0x166: "mov word ptr [r9], 0xe0",
            0x16e: f"mov rax, qword ptr [rcx + {m+48:#x}]",
            0x175: f"cmp rax, qword ptr [rcx + {m+40:#x}]", 0x17c: "jae 0x1d9",
            0x1d9: "mov word ptr [r9], 0xdf", 0x17e: "movabs rcx, 0x8000000000000000",
            0x188: "add rcx, 0x1b", 0x193: "cmp qword ptr [rdx], rcx", 0x196: "je 0x1e1",
            0x198: "mov word ptr [r9], 0xc8", 0x1a3: "cmp rcx, 0x2710", 0x1aa: "jb 0x1c0",
            0x1ac: "mov eax, 0xffffffff", 0x1b1: "cmp rcx, 0x5f45a60", 0x1b8: "jae 0x1c2",
            0x1ba: "add ecx, 0x186a0", 0x1c2: "mov dword ptr [r9 + 4], eax",
            0x1cd: "movups xmmword ptr [r9 + 8], xmm0", 0x1d2: "movups xmmword ptr [r9 + 0x18], xmm1",
        }
        target_sites = verify_sites(asm, target)
        object_sites = verify_sites(local, projection)
        for code, va, sites, edits in (
                (ref, a, target, [0x1db, 0x204, 0x253, 0x267, 0x4de, 0x4f0, 0x513]),
                (raw, 0, projection, [0x23, 0x164, 0x17c, 0x188, 0x1aa, 0x1b8, 0x1c2])):
            for off in edits:
                i = next(CS.disasm(code[off:], va+off, 1))
                bad = bytearray(code)
                bad[off+i.size-1] ^= 1
                try:
                    verify_sites(decode(bad, va), sites)
                except ValueError:
                    continue
                raise ValueError(("accepted operand corruption", hex(off)))
        other = "narrow" if name == "wide" else "wide"
        try:
            verify_sites(decode(objects[other][0], 0), projection)
        except ValueError:
            pass
        else:
            raise ValueError("accepted a different state layout")
        diff = [i for i, (x,y) in enumerate(zip(ref, raw)) if x != y]
        result[name] = dict(start=a, end=fdes[a], caller=caller, site=caller+0x271,
            helper=helper, target_hash=digest(ref), target_sites=target_sites,
            raw_hash=digest(raw), raw_offset=len(output), raw_size=len(raw), object_sites=object_sites,
            relocations=rows, unequal_common_offsets=diff, missing_tail=len(ref)-len(raw))
        print(name, hex(a), hex(fdes[a]), "map", hex(m), "callee", hex(helper),
              "sites", len(target), len(projection), "controls 15")
        print("raw", len(raw), "same offset equal", len(raw)-len(diff),
              "target", len(ref), "unmatched tail", len(ref)-len(raw), digest(raw))
        output.extend(raw)
    return {"node": NODE, "map": MAP, "cases": result}, output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(node) == NODE, "node #115")
    print("RE-006-i3915-insert-gates", NODE, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
    objects = build()
    check(objects == build(), "unstable sections or RELA")
    print("two builds, five tests each, 4320 guard cases per suite")
    result, raw = evidence(node, objects)
    for name, data in (("records.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()), ("raw.bin", raw)):
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name)


if __name__ == "__main__":
    main()
