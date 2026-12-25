"""Static comparison of the two parking_lot_core bucket loops in the mutex caller."""
from pathlib import Path
from hashlib import sha256
import json
import os
import struct
import sys
import tarfile
import tomllib

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = 0x5bb59d0
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = HERE.parent / "RE-002-node115-parking-lot-link/linked-comparison.json"
vendor = b"/home/ubuntu/hl/code_Mainnet/z_vendor/parking_lot_core/src/parking_lot.rs"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(raw):
    return sha256(raw).hexdigest()


def source():
    cache = Path(os.getenv("CARGO_HOME", Path.home()/".cargo")) / "registry/cache"
    lock = tomllib.loads((HERE/"Cargo.lock").read_text())
    for pkg in lock["package"]:
        if pkg["name"] not in ("cfg-if", "libc", "lock_api", "parking_lot", "parking_lot_core", "scopeguard", "smallvec"):
            continue
        stem = pkg["name"] + "-" + pkg["version"]
        path = next(cache.glob("*/" + stem + ".crate"))
        require(digest(path.read_bytes()) == pkg["checksum"], stem)
        if pkg["name"] == "parking_lot_core":
            with tarfile.open(path) as ar:
                raw = ar.extractfile(stem + "/src/parking_lot.rs").read()
            print(stem, pkg["checksum"], "parking_lot.rs", digest(raw))
            lines = raw.splitlines()
    return lines


def candidate():
    hits = []
    for path in Path(sys.argv[1]).glob("parking_lot-*.rcgu.o"):
        elf = ELFFile(path.open("rb"))
        for sec in elf.iter_sections():
            if sec.name.startswith(".text") and "RawMutex9lock_slow" in sec.name:
                hits.append((elf, sec))
    (elf, sec), = hits
    symbols = elf.get_section_by_name(".symtab")
    refs = {}
    for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        if r["r_info_type"] == 2 and sym["st_shndx"] != "SHN_UNDEF":
            data = elf.get_section(sym["st_shndx"])
            rel, = elf.get_section_by_name(".rela" + data.name).iter_relocations()
            name = elf.get_section(symbols.get_symbol(rel["r_info_sym"])["st_shndx"])
            n, line, col = struct.unpack_from("<QII", data.data(), 8)
            require(name.data()[:n].endswith(b"/parking_lot_core-0.9.12/src/parking_lot.rs"), "path")
            refs[r["r_offset"]] = (line, col)
        elif r["r_info_type"] == 9:
            refs[r["r_offset"]] = sym.name
    return sec.data(), refs


def node(lines):
    path = Path("artifacts/node/115/hl-node")
    require(digest(path.read_bytes()) == TARGET, "digest")
    elf = ELFFile(path.open("rb"))
    require(elf["e_machine"] == "EM_X86_64", "machine")
    prior = json.loads(PRIOR.read_text())
    require(prior["target_sha256"] == TARGET, "prior")
    eh = elf.get_section_by_name(".eh_frame")
    va = 0x13c5f60
    size, back, off, count = struct.unpack_from("<IIiI", eh.data(), va-eh["sh_addr"])
    require((size, va+4-back, va+8+off, count) == (84, 0x103d604, BASE, 1693), "FDE")
    text = elf.get_section_by_name(".text")
    pos = BASE-text["sh_addr"]
    body = text.data()[pos:pos+count]
    old, = [x for x in prior["negatives"] if x["va"] == BASE]
    require(digest(body) == old["target_sha256"], "old negative")
    print("node115", TARGET, "FDE", hex(va), hex(BASE), count, digest(body))
    ro = elf.get_section_by_name(".rodata")
    require(ro.data().count(vendor) == 1 and ro["sh_addr"]+ro.data().index(vendor)+vendor.index(b"z_vendor") == 0x44f8af, "inventory")
    rel = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}
    require(all(rel[a] == v for a, v in prior["got"]), "prior GOT")
    data = elf.get_section_by_name(".data.rel.ro")
    raw = data.data()
    loc = {}
    for a, v in sorted(rel.items()):
        if v != 0x44f892:
            continue
        n, line, col = struct.unpack_from("<QII", raw, a-data["sh_addr"]+8)
        require(n == len(vendor) and lines[line-1][col-1:].strip(), "location")
        loc[a] = line, col
    require(len(loc) == 24, "location count")
    print("location records", len(loc), "unique", len(set(loc.values())))
    return body, rel, loc


def decode(body, start):
    ins = {i.address: i for i in md.disasm(body, start)}
    require(sum(i.size for i in ins.values()) == len(body), "decode")
    return ins


# Pair the source section offsets with target VAs. Success leaves the slice.
loops = [(0xd0, 0x17e, 0x5bb5aa0, 0x5bb5b42),
         (0x390, 0x45e, 0x5bb5e30, 0x5bb5f0a)]
external = {0x60f: 0x5bb6013, 0x61e: 0x5bb6022, 0x62d: 0x5bb6031,
            0x639: 0x5bb603d, 0x17e: 0x5bb5b42, 0x471: 0x5bb5f0a}
slots = {"unlock_slow": 0x64ec150, "create_hashtable": 0x64ec158, "9lock_slow": 0x64ec160}


def rip(i):
    return i.address+i.size+i.disp


def compare(src, dst, refs, rel, loc, verbose=True):
    for p, q in [(0x61, 0x5bb5a31), (0x60f, 0x5bb6013), (0x61e, 0x5bb6022), (0x62d, 0x5bb6031)]:
        a, b = src[p], dst[q]
        line = refs[p+a.disp_offset]
        require(a.mnemonic == b.mnemonic == "lea" and line == loc[rip(b)], "coordinate")
        if verbose:
            print("location", hex(p), hex(q), hex(rip(b)), *line)
    for p, q, name, target in [(0x616, 0x5bb601a, "shr_overflow", 0x1681e20),
                               (0x625, 0x5bb6029, "sub_overflow", 0x1681e40),
                               (0x63e, 0x5bb6042, "panic_bounds_check", 0x1680cbf)]:
        require(name in refs[p+2] and dst[q].mnemonic == "call" and rel[rip(dst[q])] == target,
                "panic destination")
        if verbose:
            print("panic candidate", name, hex(q), hex(target))
    for p, q in [(0x18, 0x5bb59e8), (0x1b, 0x5bb59eb), (0x3f, 0x5bb5a0f), (0x42, 0x5bb5a12)]:
        require(src[p].bytes == dst[q].bytes, "precomputed hash")
    require(src[0x46].op_str == "qword ptr [rsp + 0x38], rcx"
            and dst[0x5bb5a16].op_str == "qword ptr [rsp + 0x50], rcx", "hash spill")
    require("HASHTABLE" in refs[0x5d] and rip(dst[0x5bb5a2a]) == 0x64ec148, "table")
    require(dst[0x5bb5a3d].op_str == "ebp, 1", "first lock value")
    for j, (lo, hi, begin, end) in enumerate(loops):
        left = [i for p, i in src.items() if lo <= p < hi]
        right = [i for p, i in dst.items() if begin <= p < end]
        require(src[lo] and dst[begin] and left[-1].address+left[-1].size == hi
                and right[-1].address+right[-1].size == end, "slice bounds")
        def remove_one(seq, addr):
            i = next(i for i in seq if i.address == addr)
            require((i.mnemonic, i.op_str) == ("mov", "edx, 1"), "lock value")
            seq.remove(i)
        remove_one(left, (0x113, 0x40a)[j])
        if j:
            remove_one(right, 0x5bb5e80)
        if j:
            # Candidate jumps to the shared reload. Node duplicates that
            # block after unlock, reversing the test and fallthrough.
            require(src[0x459].mnemonic == "jmp" and src[0x459].operands[0].imm == 0x3b3,
                    "source reload")
            for x, y in [(0x5bb5eef, 0x5bb5e53), (0x5bb5ef3, 0x5bb5e57)]:
                require(dst[x].bytes == dst[y].bytes, "duplicated table test")
            require(dst[0x5bb5ef6].mnemonic == "jne" and dst[0x5bb5ef6].operands[0].imm == 0x5bb5e60
                    and dst[0x5bb5ef6].size == 6, "reload non-null")
            left = ([i for i in left if i.address < 0x437 or 0x445 <= i.address < 0x459]
                    + [i for i in left if 0x437 <= i.address < 0x445])
            right = [i for i in right if not 0x5bb5eef <= i.address < 0x5bb5efc]
        pairs = list(zip(left, right, strict=True))
        labels = external | {a.address: b.address for a, b in pairs}
        branches = calls = exact = 0
        for a, b in pairs:
            require(a.mnemonic == b.mnemonic, "opcode " + hex(b.address))
            exact += (a.bytes == b.bytes) * a.size
            if a.group(cs.CS_GRP_JUMP):
                dest = b.operands[0].imm
                require(dest in dst and labels[a.operands[0].imm] == dest, "edge " + hex(b.address))
                branches += 1
            elif a.mnemonic == "call":
                symbol = refs[a.address+a.disp_offset]
                slot, = [v for k, v in slots.items() if k in symbol]
                require(a.bytes[:2] == b.bytes[:2] == b"\xff\x15" and rip(b) == slot, "callee")
                calls += 1
                if verbose:
                    print("call", hex(a.address), hex(b.address), hex(slot), hex(rel[slot]))
            else:
                op = a.op_str
                if j:
                    op = op.replace("r12", "BUCKET").replace("rbp", "r12").replace("BUCKET", "rbp")
                    op = op.replace("[rsp + 0x10]", "[rsp + 8]")
                else:
                    op = op.replace("[rsp + 0x38]", "[rsp + 0x50]")
                    if a.address == 0x118:
                        op = op.replace("rdx", "rbp")
                require(op == b.op_str, f"operand {b.address:x} {op} vs {b.op_str}")
        if verbose:
            print("slice", hex(begin), end-begin, "paired", len(pairs), "branches", branches,
                  "calls", calls, "identical instruction bytes", exact)


print("capstone", cs.__version__, "pyelftools", elftools.__version__)
body, rel, loc = node(source())
obj, refs = candidate()
print("RawMutex::lock_slow object", len(obj), digest(obj))
src = decode(obj, 0)
compare(src, decode(body, BASE), refs, rel, loc)
for address, reason in [(0x5bb5ed3+2, "edge 0x5bb5ed3"), (0x5bb5ede+2, "callee")]:
    bad = bytearray(body)
    bad[address-BASE] ^= 8
    try:
        compare(src, decode(bytes(bad), BASE), refs, rel, loc, False)
    except ValueError as exc:
        require(str(exc) == reason, str(exc))
        print("rejected", hex(address), reason)
    else:
        raise ValueError("accepted corruption")
