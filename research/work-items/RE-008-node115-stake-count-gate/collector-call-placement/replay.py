"""RE-008 i3926. Rebind a linked Rust collector using the wide peer and helper builds."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")
print("RE-008 #3926", sys.version, cs.__version__, elftools.__version__)
node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
print("node115", digest)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(node.open("rb"))
frames = subprocess.check_output(["readelf", "-wf", node])
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)


def read(va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    return elf.stream.read(size)


def body(va, size):
    pin = f"pc={va:016x}..{va+size:016x}"
    assert frames.count(pin.encode()) == 1
    data = read(va, size)
    print(pin, sha256(data).hexdigest())
    return data


def calls(va, data):
    ins = list(decoder.disasm(data, va))
    assert sum(i.size for i in ins) == len(data)
    result = {}
    for i in ins:
        if i.mnemonic != "call":
            continue
        op = bytes(i.bytes[:-4])
        assert op in (b"\xe8", b"\xff\x15")
        dst = i.address+i.size+int.from_bytes(i.bytes[-4:], "little", signed=True)
        result[i.address+len(op)-va] = (4 if len(op) == 1 else 9, dst)
    return result


p = Path("research/work-items/RE-001-node115-borrowed-address-sets")
census = (p/"census.json").read_bytes()
blobs = (p/"bodies.bin").read_bytes()
assert sha256(census).hexdigest() == "6a58447f70b0a3606ba87790accda9c6834262ebddbb15986eef328f7077419b"
assert sha256(blobs).hexdigest() == "426aae710a7aa6ec83b219a9ed32745ca0f301a78f537f16ce2edf1f85021153"
base = 0x22bdfa0
row, = [r for r in json.loads(census)["records"] if r["start"] == base]
raw = blobs[row["source_offset"]:]
assert len(raw) == 1177 and sha256(raw).hexdigest() == row["source_body_sha256"]
print(row["symbol"], raw.hex())
linked = calls(row["linked"], raw)
peer = calls(0x22bb880, body(0x22bb880, len(raw)))
assert len(peer) == len(linked) == len(row["relocations"]) == 13
for site in (0x28aa136, 0x28aa2a3):
    assert calls(0x28aa050, body(0x28aa050, 798))[site+1-0x28aa050] == (4, base)
    print(hex(site), read(site, 5).hex())
helpers = {
    0x238a120: ("work/wide115/238a120.placed", 0, 538),
    0x1cdcdb0: ("work/ks/deps/1cdcdb0.placed", 0, 2121),
    0x4f3cef0: ("work/ks/deps/4f3cef0.placed", 0, 326),
    0x231e050: ("research/work-items/RE-002-node115-sort-reverse-link/linked-code.bin", 2354, 142),
    0x26c8910: ("research/work-items/RE-002-node115-core-sort-link/linked-code.bin", 21134, 238),
}
for va, (name, start, n) in helpers.items():
    data = Path(name).read_bytes()[start:start+n]
    assert data == body(va, n)
    print(name, start, n)
slots = {}
for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
    if r["r_info_type"] == 8 and r["r_info_sym"] == 0:
        slots.setdefault(r["r_addend"], []).append(r["r_offset"])
destinations = {}
for token, address in [("handle_error", 0x141e264), ("_rjem_malloc", 0x6355830),
                       ("handle_alloc_error", 0x141e251), ("_rjem_sdallocx", 0x635de30),
                       ("driftsort_main", 0x4f3cef0)]:
    slot, = slots[address]
    destinations[token] = slot
    print(token, hex(slot), "RELATIVE", hex(address))
plt = elf.get_section_by_name(".rela.plt")
jump, = [r["r_offset"] for r in plt.iter_relocations() if r["r_info_type"] == 7
         and elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
resume = peer[0x495][1]
stub = read(resume, 6)
assert stub[:2] == b"\xff\x25" and resume+6+int.from_bytes(stub[2:], "little", signed=True) == jump
print("_Unwind_Resume", hex(resume), stub.hex(), hex(jump))
direct = {"4step17": 0x238a120, "do_reserve_and_handle": 0x231e050, "9bulk_push17": 0x1cdcdb0,
          "insertion_sort_shift_left": 0x26c8910, "_Unwind_Resume": resume}


def place(source, use_peer=False):
    out = bytearray(source)
    for f in row["relocations"]:
        i, kind = f["offset"], f["type"]
        assert linked[i] == (kind, f["linked"]) and peer[i][0] == kind
        name = f.get("function", f["symbol"])
        table = direct if kind == 4 else destinations
        dst, = [addr for tag, addr in table.items() if tag in name]
        if i not in (0x3ca, 0x457):
            assert dst == peer[i][1]
        elif use_peer:
            dst = peer[i][1]
        if kind == 4 and dst != resume:
            assert f["base"]+f["addend"]+4 == f["linked"]
        else:
            assert f["addend"] == -4
        if source is raw and not use_peer:
            print(hex(i), kind, name, f["addend"], hex(f["linked"]), hex(dst))
        out[i:i+4] = (dst-base-i-4).to_bytes(4, "little", signed=True)
    return out


out = place(raw)
truth = body(base, len(raw))
print("placed", out.hex())
print("raw", sum(x == y for x, y in zip(raw, truth)), "of", len(raw))
assert out == truth
bad = place(raw, True)
delta = [i for i in range(len(raw)) if bad[i] != truth[i]]
assert {i for i in peer if bad[i:i+4] != truth[i:i+4]} == {0x3ca, 0x457}
print("alternate wide peer mismatches", delta)
assert place(blobs[:1177]) != truth
for i in range(len(out)):
    mutant = out.copy()
    mutant[i] ^= 1
    assert mutant != truth
print("wrong stride and 1177 byte mutations rejected, exact", len(out), sha256(out).hexdigest())
Path("work/3926-22bdfa0.placed").write_bytes(out)
