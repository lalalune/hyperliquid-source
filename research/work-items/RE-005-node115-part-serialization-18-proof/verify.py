"""RE-005 #3907. Run from the repository root with the hydrated #115 ELF."""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

PACKET = Path(__file__).resolve().parent
SRC = Path("src/node115-gossip-response-record")
TARGET = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RECORDS = (0x2ce1730, 0x5aabd20)
NAME = b"core::option::Option<l1::node_types::round::Round>"
ALLOWED = struct.pack("<QII", 0, 0, 1)


def sha(data):
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("sha requires bytes, not %s" % type(data).__name__)
    return hashlib.sha256(data).hexdigest()


def compiler(directory):
    subprocess.run(["bash", PACKET / "build.sh", directory], check=True)
    objects = {}
    bodies = []
    for path in sorted(directory.glob("l1.l1.*.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if sym["st_info"]["type"] == "STT_OBJECT" and sym["st_size"] in (16, 50):
                    sec = elf.get_section(sym["st_shndx"])
                    start = sym["st_value"]
                    objects[sym.name] = sec.data()[start:start + sym["st_size"]]
            for sec in elf.iter_sections():
                if sec.name.startswith(".rela.text.") and "GossipStatus" in sec.name:
                    body = elf.get_section(sec["sh_info"]).data()
                    rel = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                            syms.get_symbol(r["r_info_sym"]).name)
                           for r in sec.iter_relocations()]
                    bodies.append((body, rel))
    (body, rel), = bodies
    assert len(body) == 602 and len(rel) == 8
    calls = {name for _, kind, _, name in rel if kind == 4}
    call, = calls
    demangled = subprocess.check_output(["c++filt", "-i", call], text=True).strip()
    assert demangled.startswith("<u64 as bincode_fork::Decode>::decode::<")
    print("callee", demangled)
    roles = []
    for offset, kind, addend, symbol in rel:
        assert addend == -4 and body[offset:offset + 4] == bytes(4)
        if kind == 4:
            role = "reader"
        else:
            assert kind == 2
            role = {NAME: "name", ALLOWED: "range"}[objects[symbol]]
        roles.append((offset, role))
    assert [r for _, r in roles] == ["reader"] * 4 + ["range", "range", "reader", "name"]
    print("unlinked", sha(body), roles)
    return body, roles


def verify(elf, body, roles):
    def read(va, size):
        offset, = elf.address_offsets(va, size)
        elf.stream.seek(offset)
        return elf.stream.read(size)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {}
    frames = {
        0x2ce1730: (0xd8c468, 602), 0x5aabd20: (0xfc5f8c, 602),
        0x2cd7ac0: (0xd8bc64, 229), 0x5821250: (0xf9c43c, 229),
        0x58225c0: (0xf9c6ec, 316), 0x5aac7c0: (0xfc60bc, 1122),
    }
    for va, (fde, length) in frames.items():
        size, cie, pc, span = struct.unpack("<IIiI", read(fde, 16))
        assert size >= 12 and fde + 4 - cie == 0xca6ed8
        assert (fde + 8 + pc, span) == (va, length)
        decoded = list(md.disasm(read(va, span), va))
        assert sum(i.size for i in decoded) == span
        ins.update((i.address, i) for i in decoded)
        if va in RECORDS:
            starts = {i.address for i in decoded}
            for i in decoded:
                if i.group(capstone.CS_GRP_JUMP):
                    assert i.operands[0].type == capstone.CS_OP_IMM
                    assert i.operands[0].imm in starts
            assert decoded[-1].mnemonic == "ret"
        print(f"FDE {fde:#x} {va:#x}+{span} insns={len(decoded)}")

    def show(addr):
        i = ins[addr]
        print(f"{addr:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
        return i

    def rip(addr):
        i = show(addr)
        assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
        return addr + i.size + i.disp

    assert show(0x5aac886).mnemonic == "call"
    assert ins[0x5aac886].op_str == "0x5aabd20"
    assert show(0x5aac8b7).op_str == "0x5aaca8c"
    # Separate outer Option diagnostic, independent of both record extents.
    shared = rip(0x5aac84a)
    assert read(shared, len(ALLOWED)) == ALLOWED
    assert show(0x5aac87a).op_str == "0x5aaca7f"
    assert show(0x5aaca7f).op_str == "sil, 5"
    assert read(rip(0x5aaca82), 52) == b"core::option::Option<node::gossip_rpc::GossipStatus>"
    assert show(0x5aacaa4).op_str == "qword ptr [rbx + 0x20], rax"
    ro = elf.get_section_by_name(".rodata")
    data = ro.data()

    def locations(pattern, alignment):
        at = data.find(pattern)
        while at >= 0:
            va = ro["sh_addr"] + at
            if va % alignment == 0:
                yield va
            at = data.find(pattern, at + 1)

    names = list(locations(NAME, 1))
    ranges = list(locations(ALLOWED, 8))
    assert len(names) == 2 and shared in ranges
    print("round", list(map(hex, names)), "aligned ranges", len(ranges), "outer", hex(shared))
    prior = PACKET.parent / "RE-005-node115-bincode-fork-cross-cgu-reloc-placements"
    report = json.loads((prior / "linked-comparison.json").read_text())
    assert report["target"]["sha256"] == DIGEST
    readers = []
    for w in report["windows"]:
        va = int(w["start"], 16)
        if va in (0x2cd7ac0, 0x5821250):
            assert w["raw_equal"] and "2deyNt" in w["symbol"]
            assert sha(read(va, 229)) == w["linked_sha256"]
            readers.append(va)
    assert sorted(readers) == [0x2cd7ac0, 0x5821250]

    for index, va in enumerate(RECORDS):
        destinations = dict(reader=min(readers, key=lambda x: abs(x - va)),
                            name=names[index], range=shared)

        def link(symbols):
            linked = bytearray(body)
            for offset, role in roles:
                struct.pack_into("<i", linked, offset, symbols[role] - 4 - (va + offset))
            return bytes(linked)

        linked = link(destinations)
        target = read(va, len(body))
        assert linked == target
        for offset, role in roles:
            if role == "reader":
                i = show(va + offset - 1)
                assert i.mnemonic == "call" and i.operands[0].imm == destinations[role]
            else:
                assert rip(va + offset - 3) == destinations[role]
        print(hex(va), "unlinked differences", sum(a != b for a, b in zip(body, target)),
              "linked 602/602", sha(linked))
        for key, alternate in (("name", names[1-index]), ("range", next(x for x in ranges if x != shared)),
                               ("reader", next(x for x in readers if x != destinations["reader"]))):
            wrong = link({**destinations, key: alternate})
            diff = [n for n, (a, b) in enumerate(zip(wrong, target)) if a != b]
            assert diff and all(any(r == key and off <= n < off+4 for off, r in roles) for n in diff)
            print("rejected", key, hex(alternate), diff)

    assert show(0x582127d).op_str == "rax, 8"
    assert show(0x5821281).mnemonic == "jbe" and ins[0x5821281].op_str == "0x58212f1"
    slot = rip(0x58212fa)
    rela = elf.get_section_by_name(".rela.dyn").data()
    assert rela.count(struct.pack("<QQq", slot, 8, 0x58225c0)) == 1
    print("RELATIVE", hex(slot), "-> 0x58225c0")
    for addr, expected in {
        0x58225d9: "mov qword ptr [rsi], r9",
        0x58225dc: "mov qword ptr [rsi + 8], r10",
        0x582129b: "add edx, 0xffffff05",
        0x58212a1: "cmp edx, 3",
        0x58212a4: "ja 0x582131d",
        0x5821320: "mov esi, 2",
        0x5821325: "mov edx, 0xc",
        0x5822605: "add r8d, 0xffffff05",
        0x582260c: "cmp r8d, 3",
        0x5822610: "ja 0x58226e4",
        0x58226e7: "mov esi, 3",
        0x58226ec: "mov edx, 0xc",
    }.items():
        i = show(addr)
        assert i.mnemonic + " " + i.op_str == expected
    invalid = rip(0x582132a)
    assert invalid == rip(0x58226f1)
    assert rela.count(struct.pack("<QQq", invalid, 8, 0x5822700)) == 1
    for i in md.disasm(read(0x5822700, 14), 0x5822700):
        print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def probe(directory):
    subprocess.run(["cargo", "+1.95.0", "build", "-q", "-j2", "--offline", "--locked",
                    "--manifest-path", SRC / "Cargo.toml", "--target-dir", directory,
                    "--bin", "gossip-response-record-probe"], check=True)
    cases = []
    for width in (8, 9):
        for marker, label, advance in [(250, "ok:1:2:3:4:250", 1),
                                       (255, f"e3:{3 if width == 8 else 2}:12", int(width == 8))]:
            wire = bytes([1, 2, 3, 4, 1, marker]) + bytes(width - 1)
            cases.append((f"1\t0\t41\t{wire.hex()}", f"{label}|{5+advance}|41"))
    cases.extend([("1\t0\t33\t01020304ff00", "e5:255|5|33"),
                  ("1\t0\t32\t01020304ff00", "e2|4|33")])
    rows = "".join(line + "\n" for line, _ in cases)
    out = subprocess.check_output([directory / "debug/gossip-response-record-probe"],
                                  input=rows, text=True).splitlines()
    for (line, expected), actual in zip(cases, out, strict=True):
        print("probe", line, actual)
        assert actual == expected


print("RE-005 #3907", DIGEST, "capstone", capstone.__version__, "elftools", elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp, TARGET.open("rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == DIGEST
    f.seek(0)
    verify(ELFFile(f), *compiler(Path(tmp)))
    probe(Path(tmp))
