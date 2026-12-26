"""Static #115 block-order and tail comparison. Run after make fde-index."""

EXPECTED_OFFLINE_EXACT = ['start end stride cgu1_offset peer cgu16_offset tail peer_tail child_bytes leaf internal location peer_location result', '0x22f9950 0x22f9977 16 1271 0x1879a40 1232 0x246fde0 0x246fde0 845 192 288 0x642fba8 0x642fba8 same-VA', '0x22f9980 0x22f99a7 16 1271 0x1879a40 1232 0x246fde0 0x246fde0 845 192 288 0x642fba8 0x642fba8 same-VA', '0x22fa500 0x22fa52b 12 925 0x187a340 882 0x2476790 0x2476790 845 144 240 0x642fba8 0x642fba8 same-VA', '0x22faa40 0x22faa6b 20 1613 0x187ab20 1570 0x24726c0 0x24726c0 845 232 328 0x642fba8 0x642fba8 same-VA', '0x22fb4f0 0x22fb517 56 4633 0x187ba00 4594 0x2470760 0x2470760 849 632 728 0x642fba8 0x642fba8 same-VA', '0x22fcce0 0x22fcd0b 24 1969 0x187d530 1926 0x2470e10 0x2470e10 849 232 328 0x642fba8 0x642fba8 same-VA', '0x22fd5c0 0x22fd5eb 72 5951 0x187db30 5908 0x2477960 0x2477960 845 808 904 0x642fba8 0x642fba8 same-VA', '0x23002f0 0x2300317 56 4633 0x187ba00 4594 0x2470760 0x2470760 849 632 728 0x642fba8 0x642fba8 same-VA', '0x2300c20 0x2300c47 16 1271 0x1879a40 1232 0x246fde0 0x246fde0 845 192 288 0x642fba8 0x642fba8 same-VA', '0x2301720 0x2301747 56 4633 0x187ba00 4594 0x2470760 0x2470760 849 632 728 0x642fba8 0x642fba8 same-VA', '0x2301f80 0x2301fab 40 3357 0x187a4d0 3314 0x246e590 0x246e590 849 408 504 0x642fba8 0x642fba8 same-VA', '0x2303d10 0x2303d37 32 2687 0x3ced890 2648 0x2473980 0x3937960 829 336 432 0x642fba8 0x646ebc0 distinct-VA', '0x230cff0 0x230d01b 24 1969 0x187d530 1926 0x2470e10 0x2470e10 849 232 328 0x642fba8 0x642fba8 same-VA', '0x230e5c0 0x230e5e7 32 2687 0x187aaf0 2648 0x2474870 0x2474870 845 368 464 0x642fba8 0x642fba8 same-VA', '0x230e6b0 0x230e6d7 32 2687 0x2777090 2648 0x2474d20 0x2474d20 845 320 416 0x642fba8 0x642fba8 same-VA', '0x2311d30 0x2311d5b 48 4005 0x1889800 3962 0x2471a30 0x2471a30 849 544 640 0x642fba8 0x642fba8 same-VA']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')

_exact_packet_check()
import csv
import capstone as cs
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path("tools").resolve()))
from byte_progress import compare
from elf_index import sections


def pinned(path, digest):
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"unexpected input: {path}")
    return data


elf = pinned("artifacts/node/115/hl-node", "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
index = pinned("work/index/node-115-fde.tsv", "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447")
base = Path("research/work-items/RE-001-node115-upper-l1map-drop-variants")
blob = pinned(base / "bodies.bin", "76fcfe4d0c0cadce57ec56d20da73f152f902c6deb3359c5bf0bc68141acca64")
bodies = json.loads(pinned(base / "bodies.json", "db8559941a427b318fc399087e7fd1b17cccb9d86581a78d6a8a17060cc2f08a"))["bodies"]
ranges = sorted({(int(r["start_va"], 16), int(r["end_va"], 16))
                 for r in csv.DictReader(index.decode().splitlines(), delimiter="\t")
                 if r["section"] == ".text"})
ends = dict(ranges)
sec = {s["name"]: s for s in sections(elf)}
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def read(section, va, n):
    s = sec[section]
    delta = va - s["address"]
    require(0 <= delta <= s["size"] - n, hex(va))
    off = s["offset"] + delta
    return elf[off:off+n]


rela = sec[".rela.dyn"]
relative = {va: add for va, kind, add in struct.iter_unpack(
    "<QQq", read(".rela.dyn", rela["address"], rela["size"])) if kind == 8}
require(relative[0x64df4a0] == 0x635de30 and relative[0x64df830] == 0x1680c10, "GOT")


def decode(s):
    raw = read(".text", s, ends[s] - s)
    ins = list(decoder.disasm(raw, s))
    require(sum(i.size for i in ins) == len(raw), hex(s))
    return raw, ins


def rip(i):
    require(i.disp_size == 4 and any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                                    for o in i.operands), i.mnemonic)
    return i.address + i.size + i.disp


def wrapper(s, cgu):
    raw, ins = decode(s)
    b, = [x for x in bodies if x["codegen_units"] == cgu and x["length"] == len(raw)
          and compare(blob[x["offset"]:x["offset"]+len(raw)], raw, x["relocations"])["relocation_qualified"]]
    src = blob[b["offset"]:b["offset"]+len(raw)]
    rel = b["relocations"]
    require(not compare(src, bytes([raw[0] ^ 1]) + raw[1:], rel)["relocation_qualified"], "opcode control")
    if cgu == 1:
        br, carry, ret, adjust, direct = ins[3:8]
        small = ins[8:]
        require((br.mnemonic, br.operands[0].imm, carry.mnemonic, carry.operands[0].imm)
                == ("jo", adjust.address, "jb", small[0].address), hex(s))
    else:
        br, adjust, direct, carry = ins[3:7]
        small, ret = ins[7:-1], ins[-1]
        require((br.mnemonic, br.operands[0].imm, carry.mnemonic, carry.operands[0].imm)
                == ("jno", carry.address, "jae", ret.address), hex(s))
    require([i.mnemonic for i in ins[:3]] == ["mov", "mov", "neg"] and ret.mnemonic == "ret"
            and (adjust.mnemonic, adjust.op_str) == ("add", "rdi, 8")
            and direct.mnemonic == small[-1].mnemonic == "jmp", hex(s))
    dest = direct.operands[0].imm
    got = rip(small[-1])
    require(got == 0x64df4a0 and dest in ends, hex(s))
    for r in rel:
        off = r["offset"]
        expected = dest if r["kind"] == 4 else got
        def resolve(data):
            return s + off + struct.unpack_from("<i", data, off)[0] - r["addend"]
        bad = bytearray(raw)
        bad[off] ^= 1
        require(resolve(raw) == expected and resolve(bad) != expected, "displacement control")
    return b["row_size"], dest, b["offset"], b"".join(i.bytes for i in ins[:3]+small[:-1])


def child(s):
    raw, ins = decode(s)
    edges = [i for i in ins if any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                                  for o in i.operands)]
    slots = list(map(rip, edges))
    require([i.mnemonic for i in edges] == ["mov", "mov", "jmp", "call", "lea", "call"], hex(s))
    require(slots[:4] == [0x64df4a0]*4 and len(slots) == 6 and slots[5] == 0x64df830, hex(s))
    loc = slots[4]
    n, line, col = struct.unpack("<QII", read(".data.rel.ro", loc+8, 16))
    path = read(".rodata", relative[loc], n)
    require(n == 95 and relative[loc] == 0x43a956, "source location")
    require(path.endswith(b"/alloc/src/collections/btree/navigate.rs") and (line, col) == (600, 48), loc)
    sizes = [i.operands[1].imm for i in ins if i.mnemonic == "mov" and i.op_str.startswith("esi, 0x")]
    require(len(sizes) == 5 and sizes == [sizes[3]+96]*3 + [sizes[3], sizes[3]+96], sizes)
    # Compare every byte between displacements, then compare all six resolved references.
    spans, pos = [], 0
    for i in edges:
        off = i.address - s + i.disp_offset
        spans.append(raw[pos:off])
        pos = off + 4
    spans.append(raw[pos:])
    return (spans, slots[:4], relative[loc], path, line, col, slots[5]), loc, sizes[3], sizes[0]


print("start end stride cgu1_offset peer cgu16_offset tail peer_tail child_bytes leaf internal location peer_location result")
pairs = list(csv.DictReader(Path(__file__).with_name("pairs.tsv").read_text().splitlines(), delimiter="\t"))
require(len(pairs) == len({p["candidate"] for p in pairs}) == 16, "cohort")
for p in pairs:
    s, ref = int(p["candidate"], 16), int(p["peer"], 16)
    stride, t, off, ops = wrapper(s, 1)
    other, u, off2, ops2 = wrapper(ref, 16)
    require((stride, ops) == (other, ops2), hex(s))
    signature, loc, leaf, internal = child(t)
    peer, loc2, _, _ = child(u)
    require((t == u) == (s != 0x2303d10), "unexpected peer address class")
    require(signature == peer and signature != child(0x2474870 if t != 0x2474870 else 0x2473980)[0],
            "child or swapped-tail control")
    print(hex(s), hex(ends[s]), stride, off, hex(ref), off2, hex(t), hex(u), ends[t]-t, leaf,
          internal, hex(loc), hex(loc2), "same-VA" if t == u else "distinct-VA")
