"""Offline Linux x86-64 node #115 inflate consumer checks. Run at repo root."""
from hashlib import sha256
from pathlib import Path
import re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return sha256(data).hexdigest()


vendor = Path("src/node115-db/vendor")
lib = vendor / "libz-sys-1.1.33/src"
rocks = vendor / "librocksdb-sys-0.11.0+8.1.1/rocksdb/util/compression.h"


def source(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, path.name)
    print(path, expected)
    return data.decode()


print("RE-002 #3929 node #115 Linux x86-64 ec24eb22a5a00d1adcfd3087caaeaef3f46f8582")
print("python3 -B research/work-items/RE-002-node115-local23-libz-sys-proof/verify.py")
rs = source(lib / "lib.rs", "8f9f42e8c80e134fa6f5724c677a341689e2e16cbe93a15495a1b4d8bfa90c49")
header = source(lib / "zlib/zlib.h", "2c404dcaa08709c2a129aea18f3dad4fb5acc5cb52ef12b6223bf8e78c195801")
c = source(lib / "zlib/inflate.c", "c91ab7595ba8ef11030af76a614fc3138d0ec4cf995f171a9f435e19b1e6d7bc")
cpp = source(rocks, "c0f49950161c93c0ba7ffa937812ff0520629fdfbf3818eed9acd478fb2b4184")
body = cpp.split("inline CacheAllocationPtr Zlib_Uncompress(", 1)[1].split("#else", 1)[0]
for term in ("inflate(&_stream, Z_SYNC_FLUSH)", "output_len / 5",
             "output_len_delta < 10 ? 10 : output_len_delta",
             "memcpy(tmp.get(), output.get(), old_sz)", "output_len - _stream.avail_out"):
    require(term in body, term)
for term in ("put = strm->next_out", "left = strm->avail_out", "ZFREE(strm, strm->state)"):
    require(term in c, term)
for name, value in (("Z_SYNC_FLUSH", 2), ("Z_OK", 0), ("Z_STREAM_END", 1)):
    require(f"pub const {name}: c_int = {value};" in rs and
            re.search(rf"#define\s+{name}\s+{value}\b", header), name)
require('#define ZLIB_VERSION "1.4"' in header, "source header")

# Derive the output field offsets under the stock Linux LP64 binding.
fields = rs.split("pub struct z_stream {", 1)[1].split("}", 1)[0]
layout = {}
cursor = 0
for name, ty in re.findall(r"pub (\w+): ([^,]+),", fields)[:5]:
    width = {"*mut Bytef": 8, "uInt": 4, "z_size": 8}[ty]
    cursor = (cursor + width - 1) // width * width
    layout[name] = cursor
    cursor += width
require(layout["next_out"] == 24 and layout["avail_out"] == 32, "LP64 layout")
require("pub fn inflate(strm: z_streamp, flush: c_int) -> c_int;" in rs, "inflate ABI")

with open("artifacts/node/115/hl-node", "rb") as f:
    node = digest(f.read())
    require(node == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
    print("node", node)
    elf = ELFFile(f)
    require(elf["e_machine"] == "EM_X86_64", "architecture")
    sections = [elf.get_section_by_name(n) for n in (".text", ".plt", ".rodata")]

    def read(addr, size):
        for s in sections:
            offset = addr - s["sh_addr"]
            if 0 <= offset <= s["sh_size"] - size:
                f.seek(s["sh_offset"] + offset)
                return f.read(size)
        raise ValueError(hex(addr))

    plt = 0x63f0a60
    stub = read(plt, 6)
    require(stub[:2] == b"\xff\x25", "PLT jump")
    slot = plt + 6 + int.from_bytes(stub[2:], "little", signed=True)
    rel = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(rel["sh_link"])
    matches = [(r["r_info_type"], symbols.get_symbol(r["r_info_sym"]).name)
               for r in rel.iter_relocations() if r["r_offset"] == slot]
    require(matches == [(7, "memcpy")], "memcpy binding")
    print(f"PLT {plt:#x} {stub.hex()} -> {slot:#x} R_X86_64_JUMP_SLOT memcpy")
    require(read(0x433f30, 6) == b"1.3.1\0", "caller version")
    print("caller literal 0x433f30 1.3.1 vs vendor header 1.4")

    md = Cs(CS_ARCH_X86, CS_MODE_64)

    def decode(start, end, raw=None):
        data = read(start, end-start) if raw is None else raw
        ins = list(md.disasm(data, start))
        require(sum(i.size for i in ins) == end-start, "decode")
        return [i.mnemonic + " " + i.op_str.replace(" ptr ", "").replace(" ", "")
                for i in ins]

    def check(start, end, expected, raw=None):
        actual = decode(start, end, raw)
        for j, (got, want) in enumerate(zip(actual, expected)):
            require(got == want, f"{start:#x} instruction {j}: {got} expected {want}")
        require(len(actual) == len(expected), "length")
        if raw is None:
            print(f"{start:#x}..{end:#x}", read(start, end-start).hex())

    for start, end, expected in (
        (0x6305940, 0x6307c34, "e691746ab7c5247518e38ddf05bf567f4a7332530bb29477e5309c90fe820090"),
        (0x6307c40, 0x6307cd6, "6d94613734861c10884b5a5094a9676cf441147f71e4e12780835f8af16492b4"),
    ):
        require(digest(read(start, end-start)) == expected, "callee")
        print(f"callee {start:#x}..{end:#x}", expected)
    check(0x6305970, 0x6305973, ["mov r12,rdi"])
    check(0x63059cf, 0x63059d3, ["mov rbx,qword[rdi+0x18]"])
    check(0x6305a02, 0x6305a07, ["mov edi,dword[r12+0x20]"])

    for first, init, loop, done, grow, end, base, saved, cap in (
        (True, 0x5db13a4, 0x5db1458, 0x5db1b0d, 0x5db1b5c, 0x5db1bed, 0xb0, 0x140, 0x124),
        (False, 0x616c5fc, 0x616c698, 0x616caf0, 0x616cb40, 0x616cbea, 0xd0, 0x110, 0xe0),
    ):
        stream = f"mov rdi,qword[rbp-{saved:#x}]"
        capacity = f"dword[rbp-{cap:#x}]"
        nxt = f"qword[rbp-{base-layout['next_out']:#x}]"
        avail = f"dword[rbp-{base-layout['avail_out']:#x}]"
        print(f"stream rbp-{base:#x} next_out={nxt} avail_out={avail}")
        setup = decode(init, init+52)
        require(setup[0] == f"lea rdi,[rbp-{base:#x}]" and
                setup[4] == "mov r10,rdi" and setup[5] == f"mov qword[rbp-{saved:#x}],rdi" and
                setup[-2:] == ["mov rdi,r10", "call 0x6305810"], "stream origin")
        require(init + 36 + int.from_bytes(read(init+32, 4), "little", signed=True)
                == 0x433f30, "version reference")
        print(f"{init:#x}", read(init, 52).hex())
        dispatch = [stream, "mov esi,2", "call 0x6305940", "test eax,eax",
                    f"je {grow:#x}", "cmp eax,1", f"je {done:#x}", stream, "call 0x6307c40"]
        check(loop, loop+46, dispatch)
        result = ([f"mov r14d,{capacity}", f"sub r14d,{avail}"] if first else
                  [f"mov edx,{capacity}", f"sub edx,{avail}", "mov qword[rbp-0xf0],rdx"])
        check(done, done+(26 if first else 31), [stream, *result, "call 0x6307c40"])
        scale = ["shr rax,0x22", "cmp eax,edx", "cmovb eax,edx"]
        alloc = [f"mov {capacity},esi", "call qword[rax+0x98]"]
        if first:
            retry = [
                f"mov r14d,{capacity}", "mov eax,0xcccccccd", "mov edx,0xa", "mov rdi,r12",
                "imul rax,r14", "mov r13,r14", *scale, "lea esi,[rax+r14]",
                "mov rax,qword[r12]", *alloc, "mov rsi,qword[rbp-0x138]", "mov rdx,r14",
                "mov rdi,rax", "mov qword[rbp-0x168],rax", "call 0x63f0a60",
                "mov rax,qword[r12]", "mov rsi,qword[rbp-0x138]", "mov rdi,r12",
                "call qword[rax+0xa0]", "mov rcx,qword[rbp-0x168]", f"mov eax,{capacity}",
                "add r14,rcx", "sub eax,r13d", "mov qword[rbp-0x138],rcx", f"mov {nxt},r14"]
        else:
            retry = [
                f"mov eax,{capacity}", "mov edx,0xa", "mov rdi,r14", "mov rcx,rax",
                "mov eax,0xcccccccd", "imul rax,rcx", "mov qword[rbp-0xf0],rcx",
                "mov dword[rbp-0x100],ecx", *scale, "lea esi,[rax+rcx]", "mov rax,qword[r14]",
                *alloc, "mov rdx,qword[rbp-0xf0]", "mov rsi,qword[rbp-0xf8]", "mov rdi,rax",
                "mov qword[rbp-0x118],rax", "call 0x63f0a60", "mov rax,qword[r14]",
                "mov rsi,qword[rbp-0xf8]", "mov rdi,r14", "call qword[rax+0xa0]",
                "mov rcx,qword[rbp-0x118]", "mov rax,qword[rbp-0xf0]", "mov edx,dword[rbp-0x100]",
                "add rax,rcx", "mov qword[rbp-0xf8],rcx", f"mov {nxt},rax",
                f"mov eax,{capacity}", "sub eax,edx"]
        retry += [f"mov {avail},eax", f"jmp {loop:#x}"]
        check(grow, end, retry)
        for addr, stop, expected, offset in ((loop, loop+46, dispatch, 13),
                                             (grow, end, retry, end-grow-9)):
            bad = bytearray(read(addr, stop-addr))
            bad[offset] ^= 1
            try:
                check(addr, stop, expected, bytes(bad))
            except ValueError as error:
                require(str(error).startswith(f"{addr:#x} instruction"), "control")
                print(f"rejected XOR 1 at {addr+offset:#x}", error)
            else:
                raise ValueError("corruption accepted")

for n in (0, 1, 49, 50, 54, 55, 56, 4096, 1000000):
    delta = max(10, (n * 0xcccccccd) >> 34)
    require(delta == max(10, n // 5), "growth")
    print(f"capacity {n} -> {n+delta} avail_out {delta}")
print("PASS 2 dispatches, 2 complete retry blocks, 4 inflateEnd calls, 4 corruptions rejected")
