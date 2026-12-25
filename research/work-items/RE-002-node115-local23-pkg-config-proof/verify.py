"""RE-002 #3929. Static bzip2 consumer unwind replay from the repository root."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def pinned(path, expected):
    data = path.read_bytes()
    check(digest(data) == expected, str(path))
    print(path.as_posix(), expected)
    return data


vendor = Path("src/node115-db/vendor")
pkg = vendor / "pkg-config-0.3.34"
bz = vendor / "bzip2-sys-0.1.13+1.0.8"
rocks = vendor / "librocksdb-sys-0.11.0+8.1.1"
pinned(pkg / "Cargo.toml", "26612dc6bbb8c045f4c91f95fc026b926e9adb942655dddfd21ffecf2595b70b")
pinned(pkg / "src/lib.rs", "30aa8db7d5e696f19306731710161afa595bc6b22f76a014e40fbf1dac715b81")
pinned(bz / "Cargo.toml", "a4c184b25d61fa988423fd3282c0da7637980ab92f81e8b14067f850e822ea0f")
pinned(bz / "build.rs", "b114f9e57458c18d9dcd601064b1b74807ce02aeff230a3f68d117cee7b0de35")
pinned(bz / "bzip2-1.0.8/bzlib.c", "d06cf1bd991df1f2dc8ef4f7713d186eb636767111cbd4807ef5fc4a54ca6838")
pinned(rocks / "Cargo.toml", "cd87715ea831828a0d0520a99cfa912dfcecbcab976c15af2303d8f7b1849b81")
pinned(rocks / "rocksdb/util/compression.h", "c0f49950161c93c0ba7ffa937812ff0520629fdfbf3818eed9acd478fb2b4184")
pinned(rocks / "rocksdb/memory/memory_allocator.h", "32ed23b8a6c69e0ae8e4858c1d043c2866a85a682579d4c0ef148c6f1d83d0b0")
target = Path("artifacts/node/115/hl-node")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = pinned(target, sha)
prior = Path("research/work-items/RE-002-node115-bzip2-c-link")
report = json.loads(pinned(prior / "linked-comparison.json",
                           "3f10b461cbc631adcf1d2296ec065f3f3a58f3cd4f99385b58ef848dc656f092"))
linked = pinned(prior / "linked-code.bin",
                "2fea8200168576f7b5216df24e6e107b16204d6d9ae80548dddab4d7aa1bb93b")
check(report["target_sha256"] == sha, "link target")
with target.open("rb") as stream:
    elf = ELFFile(stream)
    bounds = {}
    for name in (".text", ".plt", ".eh_frame_hdr", ".eh_frame", ".gcc_except_table"):
        s = elf.get_section_by_name(name)
        bounds[name] = s["sh_addr"], s["sh_offset"], s["sh_size"]
    imports = {}
    for name, kind in ((".rela.plt", 7), (".rela.dyn", 1)):
        reloc = elf.get_section_by_name(name)
        symbols = elf.get_section(reloc["sh_link"])
        for r in reloc.iter_relocations():
            if r["r_info_type"] == kind and r["r_addend"] == 0:
                imports[r["r_offset"]] = symbols.get_symbol(r["r_info_sym"]).name


def read(section, va, size):
    base, offset, length = bounds[section]
    check(base <= va <= base + length - size, section)
    start = offset + va - base
    return raw[start:start + size]


def relative(data, i, va):
    return va + i + unpack_from("<i", data, i)[0]


hdr = bounds[".eh_frame_hdr"][0]
header = read(".eh_frame_hdr", hdr, bounds[".eh_frame_hdr"][2])
check(header[:4].hex() == "011b033b", "header encoding")
count = unpack_from("<I", header, 8)[0]


def frame(start, size):
    lo, hi = 0, count
    while lo < hi:
        mid = (lo + hi) // 2
        pc, delta = unpack_from("<ii", header, 12 + mid * 8)
        if hdr + pc < start:
            lo = mid + 1
        elif hdr + pc > start:
            hi = mid
        else:
            break
    check(lo < hi, "header lookup")
    va = hdr + delta
    length = unpack_from("<I", read(".eh_frame", va, 4))[0]
    f = read(".eh_frame", va, length + 4)
    cie = va + 4 - unpack_from("<I", f, 4)[0]
    check(relative(f, 8, va) == start and unpack_from("<I", f, 12)[0] == size, "FDE")
    c = read(".eh_frame", cie, 24)
    lsda = None
    if c[8:15] == b"\x01zPLR\0\x01":
        check(c[15:19].hex() == "7810079b" and c[23] == 27 and
              read(".eh_frame", cie + 24, 1) == b"\x1b" and f[16] == 4, "zPLR")
        slot = relative(c, 19, cie)
        check(imports[slot] == "__gxx_personality_v0", "personality")
        lsda = relative(f, 17, va)
    else:
        check(c[8:17].hex() == "017a5200017810011b" and f[16] == 0, "zR")
    print(f"pc={start:#x}+{size} fde={va:#x} cie={cie:#x} lsda={lsda or 0:#x}", f.hex())
    return lsda


def table(start, data):
    check(data[:3].hex() == "ffff01", "LSDA encoding")
    pos = 3

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 35, 7):
            b = data[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError("ULEB")

    length = uleb()
    end = pos + length
    rows = {}
    while pos < end:
        first = pos
        pc = start + uleb()
        size = uleb()
        field = pos
        pad = uleb()
        action = uleb()
        check(pc not in rows, "duplicate")
        rows[pc] = size, start + pad if pad else 0, action, field, data[first:pos].hex()
    check(pos == end, "table length")
    return rows


def plt(pc, symbol):
    stub = read(".plt", pc, 6)
    slot = relative(stub, 2, pc) + 4
    check(stub[:2] == b"\xff\x25" and imports[slot] == symbol, symbol)
    print(f"plt={pc:#x} {stub.hex()} slot={slot:#x}", symbol)


for symbol in ("BZ2_bzDecompress", "BZ2_bzDecompressEnd"):
    row, = [r for r in report["records"] if r["symbol"] == symbol]
    off, size = row["offset"], row["length"]
    va = report["sections"][".code"]["va"] + off
    frame(va, size)
    actual = read(".text", va, size)
    check(actual == linked[off:off + size] and digest(actual) == row["sha256"], symbol)
    print(symbol, digest(actual), "differences=0")
    if symbol.endswith("End"):
        finish = va
    else:
        process = va

md = Cs(CS_ARCH_X86, CS_MODE_64)


def decode(start, size):
    code = read(".text", start, size)
    ins = {i.address: i for i in md.disasm(code, start)}
    check(sum(i.size for i in ins.values()) == size, "instruction boundaries")
    return ins


def destination(i, op):
    check(i.mnemonic == op, op)
    return int(i.op_str, 16)


def binding(rows, calls, allocations, hot):
    common = rows[calls[0]][1]
    other = rows[allocations[1]][1]
    for site, length, pad in zip((*calls, *allocations), (34, 34, 6, 5),
                                 (common, common, common, other)):
        check(rows[site][:3] == (length, pad, 0) and pad, "cleanup binding")
    check(common != other, "distinct pads")
    check(other in hot and hot[other].mnemonic == "endbr64", "invalid pad entry")
    return common, other


def study(start, size, cold, cold_size, helper, reg, offset):
    lsda = frame(start, size)
    frame(cold, cold_size)
    frame(helper, 28)
    data = read(".gcc_except_table", lsda, 256)
    rows = table(start, data)
    hot = decode(start, size)
    tail = decode(cold, cold_size)
    calls = [p for p, i in hot.items() if i.mnemonic == "call" and i.op_str == hex(process)]
    check(len(calls) == 2, "process count")
    allocations = []
    for index, pc in enumerate(calls):
        check(hot[pc + 5].op_str == "eax, eax" and hot[pc + 5].mnemonic == "test"
              and destination(hot[pc + 29], "call") == finish, "stream branch")
        growth = destination(hot[pc + 7], "je")
        alloc = next(i for p, i in hot.items() if p >= growth and i.mnemonic == "call")
        if index:
            plt(destination(alloc, "call"), "_Znam")
        else:
            check(alloc.op_str == "qword ptr [rax + 0x98]", "virtual Allocate")
        copy = next(i for p, i in hot.items() if p > alloc.address and i.mnemonic == "call")
        moves = [i.op_str for p, i in hot.items()
                 if alloc.address < p < copy.address and i.mnemonic == "mov"]
        check(f"rsi, qword ptr [rbp - {offset:#x}]" in moves and "rdi, rax" in moves,
              "copy from cleanup slot")
        plt(destination(copy, "call"), "memcpy")
        allocations.append(alloc.address)
        print(f"process={pc:#x}", read(".text", pc, 34).hex(),
              f"growth={growth:#x}", read(".text", growth, copy.address + copy.size - growth).hex())
    common, other = binding(rows, calls, allocations, hot)
    for pc in calls + allocations:
        length, pad, action, field, encoded = rows[pc]
        print(f"row={encoded} pc={pc:#x}+{length} pad={pad:#x} action={action}")
    for pc in (allocations[0], allocations[1]):
        broken = bytearray(data)
        field = rows[pc][3]
        broken[field] ^= 1
        mutated = table(start, broken)
        try:
            binding(mutated, calls, allocations, hot)
        except ValueError as e:
            print(f"control={lsda + field:#x} xor=01 rejected", e)
        else:
            raise ValueError("accepted corruption")

    def landing(pc):
        check(hot[pc].mnemonic == "endbr64" and hot[pc + 4].mnemonic == "mov" and
              hot[pc + 4].op_str == "rbx, rax", "exception save")
        target_pc = destination(hot[pc + 7], "jmp")
        print(f"pad={pc:#x}", read(".text", pc, 12).hex(), f"cold={target_pc:#x}")
        return target_pc

    guard, body = landing(common), landing(other)
    ptr = f"qword ptr [rbp - {offset:#x}]"
    check(tail[guard].mnemonic == "cmp" and tail[guard].op_str == ptr + ", 0"
          and guard + 8 + tail[guard + 8].size == body, "guard")
    skip = destination(tail[guard + 8], "je")
    check(tail[body].mnemonic == tail[body + 7].mnemonic == "mov"
          and tail[body].op_str == "rsi, " + ptr and tail[body + 7].op_str == "rdi, " + reg
          and destination(tail[body + 10], "call") == helper, "deleter ABI")
    after = body + 15
    check(skip == after or destination(tail[after], "jmp") == skip, "cleanup join")
    print(f"guard={guard:#x} body={body:#x} join={skip:#x} allocator={reg} ptr=rbp-{offset:#x}",
          read(".text", guard, after - guard + (5 if skip != after else 0)).hex())
    h = list(decode(helper, 28).values())
    expected = ["test rdi, rdi", f"je {helper+14:#x}", "mov rax, qword ptr [rdi]",
                "jmp qword ptr [rax + 0xa0]", "test rsi, rsi", f"je {helper+27:#x}",
                "mov rdi, rsi", "jmp 0x63f0dc0", "ret"]
    check([(i.mnemonic + " " + i.op_str).strip() for i in h] == expected, "deleter")
    print(f"helper={helper:#x}", read(".text", helper, 28).hex())
    plt(destination(h[-2], "jmp"), "_ZdaPv")


study(0x5db0df0, 4389, 0x5db0c9e, 338, 0x5db06f8, "r12", 0x138)
study(0x616c010, 4113, 0x616beac, 341, 0x6167cb4, "r14", 0xf8)
print("PASS callers=2 cleanup_rows=8 landing_pads=4 deleters=2 rejected=4")
