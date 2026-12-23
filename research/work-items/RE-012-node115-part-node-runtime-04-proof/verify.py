"""Run from repository root. Only independently compiled Rust runs."""
import hashlib
import io
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
check(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", digest)
print("RE-012 #3927 node #115", digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(data))
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
bounds = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
ins = {}


def read(va, size):
    off, = elf.address_offsets(va, size)
    return data[off:off + size]


for start, end in [(0x595b520, 0x595bc3a), (0x5152d00, 0x515313a),
                   (0x1501290, 0x150135b), (0x15021d0, 0x150229b),
                   (0x15b58c0, 0x15b59d2), (0x15b59e0, 0x15b5af2),
                   (0x1539de0, 0x1539eaf)]:
    check(bounds[start] == end, hex(start))
    block = list(cs.disasm(read(start, end-start), start))
    check(block[-1].address + block[-1].size == end, "partial decode")
    ins.update((i.address, i) for i in block)
    print(f"FDE {start:x}..{end:x} decoded {len(block)}")


def expect(i, text):
    check(i.mnemonic + " " + i.op_str == text, f"{i.address:x} {i.mnemonic} {i.op_str} != {text}")
    print(f"{i.address:x} {i.bytes.hex()} {text}")


def rip(i):
    return i.address + i.size + i.disp


slots = {0x64e0968: 0x1501290, 0x64e09d0: 0x15021d0}
rels = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
        if r["r_info_type"] == 8 and r["r_offset"] in slots}
check(rels == slots, "collector slots")
for va, slot in zip([0x595b553, 0x595b6a5], slots):
    i = ins[va]
    check(i.mnemonic == "call" and rip(i) == slot, "adapter xref")
    print(f"{va:x} {i.bytes.hex()} call [{slot:x}] RELATIVE {rels[slot]:x}")

for line in """1501338 call 0x15b58c0
1502278 call 0x15b59e0
15b5945 call 0x1539de0
15b5a65 call 0x1539de0
595b698 mov rsi, qword ptr [rax + 8]
595b69c mov rdx, qword ptr [rax + 0x10]
595b703 mov qword ptr [rsp + 0x48], rcx
595b726 call 0x5152d00
5152d0e mov rax, qword ptr [rsi + 0x40]
5152d15 je 0x5152d51
5152d17 dec rax
5152d1a mov qword ptr [rsi + 0x40], rax
5152d40 je 0x5152ee9
5152d4c jmp 0x5152f38
5152ddf movabs rax, 0x8000000000000000
5152de9 mov qword ptr [rbx], rax
5152e10 movzx edx, word ptr [rdi + 0x112]
5152e17 mov rdi, qword ptr [rdi + rdx*8 + 0x118]
5152ebe movzx r15d, word ptr [rdi + 0x112]
5152ee3 jne 0x5152d46
5152f00 mov r14, qword ptr [rdi]
5152f10 movzx r15d, word ptr [rdi + 0x110]
5152f2f test r15, r15
5152f32 je 0x5152f00
5152f38 lea rax, [r15 - 1]
5152f45 je 0x5153025
5152f4b mov rdx, qword ptr [r14 + r15*8 + 0x110]
5152f78 mov rdx, qword ptr [rdx + r9*8 + 0x118]
515301e movzx ecx, word ptr [rdx + 0x112]
5153025 mov qword ptr [rsi + 0x28], rdx
5153031 mov qword ptr [rsi + 0x38], rcx
5153035 lea rax, [rax + rax*2]
5153039 mov rcx, qword ptr [r14 + rax*8 + 0x18]
5153042 movups xmm0, xmmword ptr [r14 + rax*8 + 8]
595b733 neg rax
595b736 jo 0x595b951
595b746 cmp r15, 4
595b74a jb 0x595b8da
595b756 cmp eax, dword ptr [r14 + r15 - 4]
595b75b jne 0x595b8da
595b764 je 0x595b720
595b774 jmp 0x595b720
595b8e4 call 0x51ded00
595b93c test r15, r15
595b945 cmp byte ptr [r14], 0x2f""".splitlines():
    addr, text = line.split(" ", 1)
    expect(ins[int(addr, 16)], text)

load = ins[0x595b750]
check(load.mnemonic == "mov" and load.op_str.startswith("eax, dword ptr [rip ") and
      rip(load) == 0x459e84, "suffix xref")
suffix = read(rip(load), ins[0x595b746].operands[1].imm)
check(suffix == b".lz4", "literal")
print(hex(load.address), load.bytes.hex(), load.op_str, hex(rip(load)), suffix)
for addr, pos, mask in [(0x5152f4b, 4, 8), (0x595b75b, 1, 1)]:
    orig = ins[addr]
    raw = bytearray(orig.bytes)
    raw[pos] ^= mask
    mutant, = cs.disasm(raw, addr)
    try:
        expect(mutant, orig.mnemonic + " " + orig.op_str)
    except ValueError as err:
        print("REJECT", raw.hex(), err)
    else:
        raise ValueError("mutation survived")

# Compare the real crate against a flat reference using the ELF tail bytes.
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = tmp + "/libpaths.rlib"
    exe = tmp + "/probe"
    rust = ["rustc", "+1.95.0", "--edition=2024"]
    subprocess.run(rust + ["--crate-name=paths", "--crate-type=rlib",
                           "src/node115-bulk-path-tree/src/lib.rs", "-o", lib], check=True)
    subprocess.run(rust + ["--extern", "paths=" + lib, "-", "-o", exe], check=True, text=True, input=r"""
fn main() {
    let tail = std::env::args().nth(1).unwrap();
    let mut cases = 0;
    for n in [12, 144, 1728] {
        for rank in [0, 1, 6, 11, 83, n/2+1, n-2].into_iter().filter(|&r| r<n) {
            for byte in 32..=126u8 {
                let mut v: Vec<_> = (0..n).map(|i| format!("{i:04}{tail}")).collect();
                v[rank].pop();
                v[rank].push(byte as char);
                let expected = v.iter().rev().find(|s| s.as_bytes().get(s.len()-4..) != Some(tail.as_bytes())).cloned();
                assert_eq!(paths::PathTree::from_sorted(v).unwrap().into_last_uncompressed(), expected);
                cases += 1;
            }
        }
    }
    println!("PASS {cases} ELF-tail differential cases");
}
""")
    sys.stdout.flush()
    subprocess.run([exe, suffix.decode()], check=True)
