"""Offline structural checks on two u64 draw sites. No target execution."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from
import tomllib

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RDX
from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROOT = Path("src/node115-l1-block-number-precompile")
V = ROOT / "vendor"
C = V / "chacha20-0.10.2"
P = V / "proptest-1.12.0"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def source(file, *patterns):
    data = file.read_bytes()
    print(file.relative_to(ROOT), sha256(data).hexdigest())
    body = " ".join(data.decode().split())
    for pattern in patterns:
        check(pattern in body, pattern)
    return data.decode()


packages = {(p["name"], p["version"]): p for p in
            tomllib.loads(source(ROOT / "Cargo.lock"))["package"]}
check("chacha20" in packages["proptest", "1.12.0"]["dependencies"] and
      "rand_core 0.10.1" in packages["chacha20", "0.10.2"]["dependencies"], "lock")
dep = tomllib.loads(source(P / "Cargo.toml"))["dependencies"]["chacha20"]
check(dep["features"] == ["rng"] and not dep["default-features"], "features")
source(P / "src/test_runner/rng.rs", "use chacha20::ChaCha20Rng;",
       "ChaCha(ChaCha20Rng)", "TestRngImpl::ChaCha(rng) => rng.next_u64()")
manifest = tomllib.loads(source(C / "Cargo.toml"))
check(manifest["package"]["version"] == "0.10.2" and
      manifest["features"]["rng"] == ["dep:rand_core"], "candidate")
source(C / "src/rng.rs", "impl_chacha_rng!(ChaCha20Rng, R20);",
       "core: BlockRng<ChaChaCore<$rounds, Legacy>>", "Ok(self.core.next_u64_from_u32())",
       "const BLOCK_WORDS: u8 = 16;", "const BUF_BLOCKS: u8 = 4;",
       "const BUFFER_SIZE: usize = (BLOCK_WORDS * BUF_BLOCKS) as usize;",
       "type Output = [u32; BUFFER_SIZE];")
source(V / "rand_core-0.10.1/src/block.rs", "self.results[0].into_usize()",
       "self.results[0] = W::from_usize(index);", "pub fn next_u64_from_u32",
       "if index < N - 1", "lo = self.results[N - 1]; self.core.generate(&mut self.results); hi = self.results[0]; new_index = 1;",
       "if index >= N { lo = hi; hi = self.results[1]; new_index = 2;",
       "self.set_index(new_index); (u64::from(hi) << 32) | u64::from(lo)")
print("candidate proptest -> ChaCha20Rng -> BlockRng cursor=output+0 width=4")

stream = open("artifacts/node/115/hl-node", "rb")
check(sha256(stream.read()).hexdigest() == DIGEST, "target")
print("node115", DIGEST)
elf = ELFFile(stream)
check(elf["e_machine"] == "EM_X86_64", "machine")
slots = {0x64e0980: 0x5bba800, 0x64e0988: 0x5bb9850}
rels = [(a, info, d) for a, info, d in iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
        if a in slots]
check(sorted(rels) == sorted((a, 8, d) for a, d in slots.items()), "RELATIVE")
for a, d in slots.items():
    print(f"RELATIVE {a:#x} -> {d:#x}")

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
text = elf.get_section_by_name(".text")
eh = elf.get_section_by_name(".eh_frame")
frames = eh.data()
code = {}
for fde, start, size in [(0x1051374, 0x1562120, 469), (0xfc4e9c, 0x5a8a1d0, 379),
                         (0xfd79e4, 0x5bb9850, 349), (0xfd7aa8, 0x5bba800, 2096)]:
    delta, length = unpack_from("<iI", frames, fde + 8 - eh["sh_addr"])
    check((fde + 8 + delta, length) == (start, size), "FDE")
    stream.seek(text["sh_offset"] + start - text["sh_addr"])
    raw = stream.read(size)
    ins = list(md.disasm(raw, start))
    check(sum(i.size for i in ins) == size, "decode")
    code.update((i.address, i) for i in ins)
    print(f"fde={fde:#x} start={start:#x} size={size} sha256={sha256(raw).hexdigest()}")


# Cross-check the actual output footprint on the inline refill arm.
stores = []
for pc, i in code.items():
    if 0x5bba86e <= pc < 0x5bbaf55 and i.mnemonic == "movdqu":
        dst = i.operands[0]
        if dst.type == X86_OP_MEM and dst.mem.base == X86_REG_RDX:
            check(not dst.mem.index and dst.size == 16, "store shape")
            stores.append((pc, dst.mem.disp))
check([d for _, d in stores] == list(range(0, 256, 16)), "output extent")
print("inline movdqu pc:rdx_offset", " ".join(f"{pc:x}:{d:x}" for pc, d in stores))
for pc, op in [(0x5bb9862, "rbx, rsi"), (0x5bb9865, "r14, rdi"),
               (0x5bb98c6, "rdi, r14"), (0x5bb98c9, "esi, 6"), (0x5bb98ce, "rdx, rbx")]:
    check((code[pc].mnemonic, code[pc].op_str) == ("mov", op), "alternate argument")
call = code[0x5bb98d1]
check(call.bytes[:2] == b"\xff\x15" and call.address + call.size + call.disp == 0x64e0980,
      "alternate refill")
print("alternate 0x5bb98d1 -> 0x64e0980", call.bytes.hex())


def verify(decoded, second, verbose=True):
    # Walk consecutive instructions, following explicitly selected branch edges.
    pc = 0x5a8a1fd if second else 0x156215c
    base, out, low, budget = (("rbp", "rax", "rbx", "rax") if second else
                              ("r14", "r14", "r15", "rcx"))
    cursor = f"qword ptr [{base} + 0x110]"

    def take(expected):
        nonlocal pc
        i = decoded[pc]
        actual = i.mnemonic + " " + i.op_str
        check(actual == expected, f"{pc:#x} expected {expected}, got {actual}")
        pc += i.size
        return i

    def rip(op, address):
        i = decoded[pc]
        return take(f"{op} qword ptr [rip + {address - pc - i.size:#x}]")

    if second:
        take("lea r15, [rbp + 0x10]")
        take("lea r12, [rbp + 0x120]")
    else:
        take("lea rax, [r14 + 0x10]")
    load = take(f"mov rcx, {cursor}")
    if second:
        take("jmp 0x5a8a23f")
        pc = 0x5a8a23f
    take("cmp rcx, 0x3f")
    take("jb 0x5a8a220" if second else "jae 0x1562190")
    slow = pc if second else 0x1562190
    if second:
        pc = 0x5a8a220
    next_reg = "rdx" if second else "rax"
    take(f"lea {next_reg}, [rcx + 2]")
    fast = take(f"mov {cursor}, {next_reg}")
    take(f"mov {out}, qword ptr [{base} + rcx*4 + 0x10]")
    if second:
        take("mov rcx, rdx")
        check(pc == 0x5a8a233, "fast join")
    if verbose:
        print(f"{base} index<63 load={load.bytes.hex()} store={fast.bytes.hex()} pair=i,i+1 next=i+2")
    pc = slow
    empty = 0x5a8a290 if second else 0x15621da
    take(f"jne {empty:#x}")
    for n in (1, 2):
        if n == 1:
            saved = take(f"mov {'ebx' if second else 'r15d'}, dword ptr [{base} + 0x10c]")
        else:
            pc = empty
        if not second:
            take("lea rdi, [r14 + 0x120]")
        rip("mov rdx,", 0x64fff30)
        take(f"mov {budget}, qword ptr [{base} + 0x158]")
        take(f"test {budget}, {budget}")
        alt = ((0x5a8a2cc, 0x5a8a2f7) if second else (0x156221b, 0x1562246))[n-1]
        take(f"jle {alt:#x}")
        take(f"cmp qword ptr [{base} + 0x160], rdx")
        take(f"js {alt:#x}")
        take(f"add {budget}, -0x100")
        take(f"mov qword ptr [{base} + 0x158], {budget}")
        if second:
            take("mov rdi, r12")
        take("mov esi, 6")
        take("mov rdx, r15" if second else "mov rdx, rax")
        normal = rip("call", 0x64e0980)
        jump = decoded[pc]
        pc = alt
        if second:
            take("mov rdi, r12")
        take("mov rsi, r15" if second else "mov rsi, rax")
        alternate = rip("call", 0x64e0988)
        check(jump.mnemonic == "jmp" and jump.operands[0].imm == pc, "refill join")
        store = take(f"mov {cursor}, {n}")
        if n == 1:
            take(f"mov {'eax' if second else 'r14d'}, dword ptr [{base} + 0x10]")
            take(f"shl {out}, 0x20")
            take(f"or {out}, {low}")
        else:
            take(f"mov {out}, qword ptr [{base} + 0x10]")
        if second:
            take(f"mov ecx, {n}")
            take("jmp 0x5a8a233")
        if verbose:
            print(f"{base} index{'=63' if n == 1 else '>63'} "
                  f"calls={normal.address:#x}/{alternate.address:#x} "
                  f"join={store.address:#x}:{store.bytes.hex()} "
                  f"pair={'old63,new0' if n == 1 else 'new0,new1'} next={n}")


for second in (False, True):
    verify(code, second)
for addr, disp, second in [(0x1562224, 0x10, False), (0x5a8a247, 0x108, True)]:
    i = code[addr]
    raw = bytearray(i.bytes)
    raw[i.disp_offset:i.disp_offset+i.disp_size] = disp.to_bytes(i.disp_size, "little")
    changed = next(md.disasm(raw, addr))
    try:
        verify({**code, addr: changed}, second, False)
    except ValueError as err:
        check(str(err).startswith(hex(addr) + " expected"), "wrong failure")
        print(f"REJECT {addr:#x} {i.bytes.hex()} -> {raw.hex()}")
    else:
        raise ValueError("accepted corrupt operand")
print("PASS 2 callers, 2 fast paths, 8 refill edges, cursor=output+256 width=8")
