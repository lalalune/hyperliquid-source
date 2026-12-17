"""RE-012 #3927. Static ELF checks and offline Rust tests. Run from repository root."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require assertions")

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(data, va):
    code = {i.address: i for i in md.disasm(data, va)}
    assert sum(i.size for i in code.values()) == len(data)
    return code


def check(code, address, expected):
    i = code[address]
    actual = f"{i.mnemonic} {i.op_str}".strip()
    assert actual == expected, (hex(address), actual, expected)
    print(f"{address:08x} {i.bytes.hex():20} {actual}")


def cutoff(code):
    check(code, 0x2dd2b3d, "cmp rcx, 0x40")
    check(code, 0x2dd2b41, "jbe 0x2dd2b82")


def target(f):
    assert hashlib.file_digest(f, "sha256").hexdigest() == digest
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"
    print("RE-012 #3927 node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)

    def read(va, size):
        f.seek(next(elf.address_offsets(va, size)))
        return f.read(size)

    # FDE record VAs from the unwind index. Decode pcrel sdata4 directly.
    frames = [
        (0xd9964c, 0x2e466b0, 761), (0x11a6388, 0x2dd2980, 599),
        (0xd42790, 0x26ca410, 188), (0x1119a3c, 0x24d6e80, 362),
        (0x1101dc0, 0x23a3800, 381), (0x10ec7e8, 0x22c48d0, 417),
        (0x130fc74, 0x4f3ac90, 272),
    ]
    code = {}
    for loc, start, size in frames:
        length, back, rel, span = struct.unpack("<IIiI", read(loc, 16))
        assert length >= 12 and loc + 4 - back in (0xca6ed8, 0x103d604)
        assert (loc + 8 + rel, span) == (start, size)
        body = decode(read(start, size), start)
        edges = 0
        for i in body.values():
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                assert i.operands[0].imm in body, hex(i.address)
                edges += 1
        print(f"FDE {loc:x} [{start:x},{start+size:x}) bytes={span} insns={len(body)} direct_jumps={edges}")
        code.update(body)
    cutoff(code)
    for va, expected in {
        0x2e467ea: "call 0x2dd2980", 0x2e467f9: "cmp byte ptr [rsp], 0",
        0x2e4680f: "jne 0x2e46997", 0x2e46815: "mov qword ptr [rbx], 4",
        0x2e46997: "mov qword ptr [rbx], 5",
        0x2dd299a: "call 0x232cd90", 0x2dd29a4: "cmp al, 0x12",
        0x2dd29a6: "jne 0x2dd2a22", 0x2dd29c1: "cmp r15, 2",
        0x2dd2a5c: "cmp r15, 0x15", 0x2dd2a76: "call 0x26ca410",
        0x2dd2aff: "cmp edi, dword ptr [r14 + rsi*8 - 0x18]",
        0x2dd2ae9: "inc rcx", 0x2dd2b82: "mov r15, rcx", 0x2dd2b85: "jmp 0x2dd29cb",
        0x2dd29cb: "mov qword ptr [rsp + 0x20], 0",
        0x2dd29d4: "mov qword ptr [rsp + 0x28], r15",
        0x2dd29e8: "xor esi, esi", 0x2dd29ea: "call 0x24d6e80",
        0x24d6e93: "mov rax, qword ptr [rdi + 0x18]",
        0x24d6e9a: "cmova rbx, rax", 0x24d6e9e: "cmp r15, rbx",
        0x24d6ea1: "jbe 0x24d6fc7", 0x24d6f7f: "je 0x24d6fab",
        0x24d6f81: "lea rax, [rbx*8]", 0x24d6f89: "lea r15, [rax + rax*2]",
        0x24d6fbb: "mov eax, 8", 0x24d6fc4: "mov qword ptr [r14], rbx",
        0x2dd2b43: "lea rax, [rcx + rcx*2]", 0x2dd2b47: "lea rax, [r14 + rax*8]",
        0x2dd2b4b: "mov qword ptr [rsp + 0x10], r14",
        0x2dd2b55: "mov qword ptr [rsp + 0x18], r14",
        0x2dd2b69: "call 0x23a3800", 0x23a3813: "call 0x22c48d0",
        0x22c48e8: "cmp r14, r12", 0x22c48eb: "je 0x22c4986",
        0x22c498e: "sub rax, r14", 0x22c4991: "shr rax, 3",
        0x22c4995: "movabs r15, 0xaaaaaaaaaaaaaaab", 0x22c499f: "imul r15, rax",
        0x22c49a3: "jmp 0x22c49b4", 0x22c49bb: "mov qword ptr [rbx + 0x10], r15",
        0x23a3908: "cmp r15, 0x15", 0x23a390c: "jae 0x23a393a",
        0x23a394b: "jmp 0x23a383f", 0x23a3844: "mov edi, 0xe8",
        0x23a38b3: "call 0x1d0e4d0",
    }.items():
        check(code, va, expected)
    slots = {0x2dd2b95: (0x64e8678, 0x4f3a610), 0x23a3945: (0x64e52d8, 0x4f3ac90),
             0x24d6f90: (0x64df588, 0x635a7a0), 0x24d6fb5: (0x64df4a0, 0x635de30)}
    relas = {a: b for a, kind, b in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if kind == 8 and a in {s[0] for s in slots.values()}}
    for va, (slot, dest) in slots.items():
        i = code[va]
        assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
        assert va + i.size + i.disp == slot and relas[slot] == dest
        print(f"{va:x} call [{slot:x}] RELATIVE -> {dest:x}")
    mutant = bytearray(read(0x2dd2980, 599))
    mutant[0x2dd2b3d - 0x2dd2980 + 3] ^= 1
    try:
        cutoff(decode(bytes(mutant), 0x2dd2980))
    except AssertionError as e:
        print("rejected ELF window mutation", e)
    else:
        raise AssertionError("cutoff mutation survived")
    return read(0x23a3858, 20)


def rust(node_init):
    parent = "src/node115-peers-response-set/Cargo.toml"
    manifest = "src/node115-peers-response-set/owned/Cargo.toml"
    opts = ["--locked", "--offline", "--manifest-path", manifest]
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp).resolve()), CARGO_BUILD_JOBS="2")
        for args in [["test", *opts[:-1], parent, "--", "--test-threads=1"],
                     ["test", *opts, "--", "--test-threads=1"],
                     ["rustc", "--release", *opts, "--lib", "--", "-Ccodegen-units=1", "--emit=obj"]]:
            cmd = ["cargo", "+1.95.0", *args]
            print(" ".join(cmd))
            out = subprocess.check_output(cmd, env=env, text=True)
            for line in out.splitlines():
                if line.startswith("test ") and line.endswith("ok"):
                    print(line)
        obj, = Path(tmp).glob("release/deps/node115_peers_owned-*.o")
        with obj.open("rb") as f:
            elf = ELFFile(f)
            section, = [s for s in elf.iter_sections() if s.name.startswith(".text.") and "PeerCollection" in s.name]
            data = section.data()
            code = decode(data, 0)
            print("PeerCollection::from bytes", len(data), "wrapper identity unmatched")
            check(code, 0x170, "cmp r15, 0x15")
            check(code, 0x234, "cmp r12, 0x41")
            check(code, 0x238, "jb 0x8b")
            check(code, 0xa3, "cmp r13, r12")
            check(code, 0x255, "mov edi, 0xe8")
            rela = elf.get_section_by_name(".rela" + section.name)
            symtab = elf.get_section(rela["sh_link"])
            symbols = {r["r_offset"]: symtab.get_symbol(r["r_info_sym"]).name for r in rela.iter_relocations()}
            for pos, name in [(0xfa, "realloc"), (0x24b, "driftsort_main"), (0x917, "driftsort_main")]:
                assert name in symbols[pos]
                print(f"object +{pos:x} {symbols[pos]}")
            assert symbols[0x24b] != symbols[0x917]
            assert data[0x26e:0x282] == node_init
            print("leaf initialization +26e == 0x23a3858 raw 20/20", node_init.hex())


with open("artifacts/node/115/hl-node", "rb") as stream:
    rust(target(stream))
