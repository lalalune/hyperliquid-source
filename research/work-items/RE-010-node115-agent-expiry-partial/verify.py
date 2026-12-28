"""RE-010 #3914: rebuild the node #115 agent-tracker expiry sweep 0x3be8660 twice and compare instructions (PARTIAL).

Never runs either ELF. The rebuild has the target size (804 B). After alignment nops are set aside and the
callees are mapped, every instruction is equal, except those that differ only because two callee-saved registers
are swapped (target rbp = protected entries, r13 = &agent; rebuild the reverse). An r13 base needs a REX prefix;
the two extra bytes are absorbed by a shorter alignment nop, so the sizes agree but the bytes do not. The script
pins that result, so any improvement or regression changes its output.
"""
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
START, END = 0x3be8660, 0x3be8984
SYMBOL = "expire_3be8660"
BIN = "hl_l1s_agerase_bin"
CALLEES = dict([
    (0x3ed2e10, "IndexMapCore$LT$K$C$V$GT$15retain_in_order"),
    (0x39094e0, "IntoIter$LT$K$C$V$C$A$GT$10dying_next"),
    (0x3ec5d20, "core11erase_index"),
    (0x4717440, "IndexMap$LT$K$C$V$C$S$GT$4hash"),
    (0x3ed4360, "IndexMapCore$LT$K$C$V$GT$16swap_remove_full"),
    (0x3ed26e0, "IndexMapCore$LT$K$C$V$GT$12get_index_of"),
    (0x4715f30, "IndexMap$LT$K$C$V$C$S$GT$11swap_remove"),
    (0x3935f50, "drop_in_place$LT$alloc..collections..btree..set..BTreeSet"),
    (0x63f0a50, "@plt"),
])
GOT = dict([(0x64df4a0, "sdallocx"), (0x64df4c0, "panic_in_cleanup")])
SWAP = dict([("rbp", "r13"), ("r13", "rbp"), ("ebp", "r13d"), ("r13d", "ebp"), ("bp", "r13w"), ("r13w", "bp"),
             ("bpl", "r13b"), ("r13b", "bpl")])
EXPECTED = dict(target_bytes=804, rebuild_bytes=804, instructions=160, identical=152, register_swap_only=8, other=0)


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def table(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def relative(data, secs):
    out = dict()
    for va, info, add in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")):
        if info & 0xffffffff == 8:
            out[va] = add
    return out


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = dict()
    for name, info, other, shndx, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            out[value] = (names[name:names.index(0, name)].decode(), size)
    return out


def plt_ranges(secs):
    return [(s["address"], s["address"] + s["size"]) for s in secs if s["name"] in (".plt", ".plt.sec")]


def unique(name, values):
    hit = [v for v in values if v in name]
    require(len(hit) == 1, "unmapped probe reference %s" % name)
    return hit[0]


def stream(body, start, data, secs, syms=None):
    """Instructions with in-body branches as instruction indexes and outside references as callee names."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(body, start))
    require(sum(i.size for i in insns) == len(body), "disassembly gap")
    index = dict((i.address, n) for n, i in enumerate(insns))
    rel = relative(data, secs)
    plts = plt_ranges(secs)
    out, pads = [], 0
    for i in insns:
        if i.mnemonic in ("nop", "int3"):
            pads += 1
            continue
        ops = i.op_str
        m = re.fullmatch(r"0x([0-9a-f]+)", ops)
        if m and (i.mnemonic == "call" or i.mnemonic.startswith("j")):
            d = int(m.group(1), 16)
            if d in index:
                ops = "L%d" % index[d]
            elif syms is None:
                require(d in CALLEES, "unmapped target callee 0x%x" % d)
                ops = CALLEES[d]
            elif any(a <= d < b for a, b in plts):
                ops = "@plt"
            else:
                ops = unique(syms[d][0], CALLEES.values())
        m = re.search(r"\[rip ([+-]) 0x([0-9a-f]+)\]", ops)
        if m:
            disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            d = i.address + i.size + disp
            require(d in rel, "GOT slot 0x%x has no RELATIVE relocation" % d)
            if syms is None:
                require(d in GOT, "unmapped target GOT 0x%x" % d)
                name = GOT[d]
            else:
                name = unique(syms[rel[d]][0], GOT.values())
            ops = ops[:m.start()] + "[GOT:" + name + "]" + ops[m.end():]
        out.append((i.mnemonic, ops))
    return out, pads


def swapped(ops):
    return re.sub(r"\b(r13[dwb]?|rbp|ebp|bpl|bp)\b", lambda m: SWAP[m.group(1)], ops)


ARCHIVE_BODY = "15d2ede6ca9a81c04f380d69f1f2882098d2f3a779c9b8f0d114e348a714c4d3"
ARCHIVE_REPORT = "30c11d0638b2615387f595d86d2e5bc92531e0ee8ca3e358621c25c6184d3e8c"
REMOVE = 0x3ed4360
REMOVE_SIZE = 734
REMOVE_NAME = "_ZN8indexmap3map4core25" + CALLEES[REMOVE]
# Four-byte operands confirmed by the auxiliary --emit-relocs link of the same caller.
REMOVE_FIELDS = (59, 524, 530, 640, 647, 653, 660, 666, 673, 679, 686, 693, 704, 711, 717, 724, 730)


def remove_address(syms):
    matches = [a for a, (name, size) in syms.items() if size == REMOVE_SIZE
               and re.fullmatch(re.escape(REMOVE_NAME) + r"17h[0-9a-f]{16}E", name)]
    require(len(matches) == 1, "wrong swap_remove_full specialization")
    return matches[0]


def remove_destination(body, va, syms):
    """The swap_remove_full call uses E8 at +0x1b6, with its operand at +0x1b7."""
    require(len(body) == END - START and body[0x1b6] == 0xe8, "expiry call shape")
    dest = va + 0x1bb + struct.unpack_from("<i", body, 0x1b7)[0]
    if syms is None:
        require(dest == REMOVE, "target swap_remove_full")
    else:
        require(remove_address(syms) == dest, "wrong swap_remove_full specialization")
    return dest


def check_remove(code):
    """Bind both live specializations to the target beyond their symbol names."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    fields = []
    for i in md.disasm(code, 0):
        if i.mnemonic == "call" and i.imm_size == 4:
            fields.append(i.address + i.imm_offset)
        if i.disp_size == 4 and "rip" in i.op_str:
            fields.append(i.address + i.disp_offset)
    require(len(code) == REMOVE_SIZE and tuple(fields) == REMOVE_FIELDS, "swap_remove_full fields")
    excluded = {off + j for off in fields for j in range(4)}
    fixed = bytes(b for n, b in enumerate(code) if n not in excluded)
    require(digest(fixed) == "3f390fe4e7e06daafce1c6620061ec273e3949834fcc9591649891e063f24bae",
            "swap_remove_full code")


def unwind_resume(data, secs):
    """Resolve the unique _Unwind_Resume import via its actual x86-64 lazy PLT stub."""
    dyn = table(data, secs, ".dynstr")
    imports = []
    for i, (off, info, other, shndx, value, size) in enumerate(
            struct.iter_unpack("<IBBHQQ", table(data, secs, ".dynsym"))):
        if dyn[off:dyn.index(0, off)] == b"_Unwind_Resume":
            require((info, other, shndx, value, size) == (0x12, 0, 0, 0, 0), "unwind import")
            imports.append(i)
    require(len(imports) == 1, "unwind symbol")
    slots = [(i, slot) for i, (slot, info, add) in enumerate(
        struct.iter_unpack("<QQq", table(data, secs, ".rela.plt")))
        if info == (imports[0] << 32 | 7) and add == 0]  # R_X86_64_JUMP_SLOT
    require(len(slots) == 1, "unwind slot")
    index, slot = slots[0]
    got, = [s for s in secs if s["name"] == ".got.plt"]
    require(slot == got["address"] + 8 * (index + 3) and slot + 8 <= got["address"] + got["size"], "PLT slot")
    plt, = [s for s in secs if s["name"] == ".plt"]
    va = plt["address"] + 16 * (index + 1)
    stub = struct.pack("<2siBiBi", b"\xff\x25", slot - va - 6, 0x68, index, 0xe9, plt["address"] - va - 16)
    require(va + 16 <= plt["address"] + plt["size"] and read(data, secs, va, 16) == stub, "unwind PLT")
    return va


def linked_caller(frozen, data):
    """Predict five call operands from link metadata, independently of the live caller bytes."""
    secs = sections(data)
    syms = symbols(data, secs)
    va, = [v for v, (name, size) in syms.items() if SYMBOL in name and size == END - START]
    got, = [s for s in secs if s["name"] == ".got"]
    relas = list(struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")))

    def slot(name, size):
        matches = [v for v, entry in syms.items() if entry == (name, size)]
        require(len(matches) == 1, "GOT specialization")
        slots = [s for s, info, add in relas if info == 8 and add == matches[0]
                 and got["address"] <= s <= got["address"] + got["size"] - 8 and s % 8 == 0]
        require(len(slots) == 1 and sum(s == slots[0] for s, _, _ in relas) == 1, "GOT binding")
        return slots[0]

    free = slot("_rjem_sdallocx", 152)
    panic = slot("_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup", 20)
    resume = unwind_resume(data, secs)
    expected = bytearray(frozen)
    for field, dest in ((0x1b7, remove_address(syms)), (0x296, free), (0x2e9, panic), (0x31a, resume), (0x320, panic)):
        struct.pack_into("<i", expected, field, dest - va - field - 4)
    return expected


def check_archive(body, report, frozen, recorded, *, images=None):
    require(digest(frozen) == ARCHIVE_BODY and digest(recorded) == ARCHIVE_REPORT, "archive digest")
    if images is None:
        # Keep the original four-argument archive check for callers without ELF witnesses.
        require(body[:0x1b7] == frozen[:0x1b7] and body[0x1bb:] == frozen[0x1bb:], "caller drift")
    else:
        first, second = images
        expected = linked_caller(frozen, first)
        require(expected == linked_caller(frozen, second), "link placement drift")
        require(body == expected, "caller drift")
    require(report["source_body_sha256"] == digest(body), "live body digest")
    archived = dict(report, source_body_sha256=digest(frozen))
    require((json.dumps(archived, indent=2) + "\n").encode() == recorded, "drift in records.json")


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    rows = eh_frame_records(data, secs)[1]
    fde, = [r for r in rows if r["start"] == START]
    remove, = [r for r in rows if r["start"] == REMOVE]
    require(remove["end"] == REMOVE + REMOVE_SIZE, "swap_remove_full FDE")
    require(fde["end"] == END, "FDE changed")
    require(unwind_resume(data, secs) == 0x63f0a50, "target unwind PLT")
    rel = relative(data, secs)
    require((rel[0x64df4a0], rel[0x64df4c0]) == (0x635de30, 0x1680cab), "target cleanup slots")
    body = read(data, secs, START, END - START)
    dest = remove_destination(body, START, None)
    check_remove(read(data, secs, dest, REMOVE_SIZE))
    return body, fde, stream(body, START, data, secs)


def build(path):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "harness/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release" / BIN).read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    (va, (name, size)), = [(v, x) for v, x in syms.items() if SYMBOL in x[0]]
    body = read(data, secs, va, size)
    dest = remove_destination(body, va, syms)
    check_remove(read(data, secs, dest, REMOVE_SIZE))
    return body, stream(body, va, data, secs, syms), data


def main():
    write = "--write" in sys.argv
    captured, fde, (tins, tpads) = target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, (pins, ppads), first_image = build(Path(tmp) / "first")
        second, analysis, second_image = build(Path(tmp) / "second")
        require(body == second and analysis == (pins, ppads), "build drift")
    require(len(tins) == len(pins), "instruction count %d vs %d" % (len(tins), len(pins)))
    same, swap, other = [], [], []
    for n, (t, p) in enumerate(zip(tins, pins)):
        if t == p:
            same.append(n)
        elif t[0] == p[0] and t[1] == swapped(p[1]):
            swap.append(n)
        else:
            other.append(dict(index=n, target=" ".join(t), rebuild=" ".join(p)))
    result = dict(target_bytes=len(captured), rebuild_bytes=len(body), instructions=len(tins), identical=len(same),
                  register_swap_only=len(swap), other=len(other))
    require(result == EXPECTED, "result changed %r" % result)
    toml = (HERE / "harness/Cargo.toml").read_text(encoding="utf-8")
    report = dict(target_sha256=SHA, fde=fde, cargo=CARGO, status="partial", builds=2,
                  profile=toml[toml.index("[profile.release]"):toml.index("[patch")].strip(),
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  callees=dict((hex(k), v) for k, v in sorted(CALLEES.items())),
                  got=dict((hex(k), v) for k, v in sorted(GOT.items())),
                  target_padding_insns=tpads, rebuild_padding_insns=ppads,
                  register_swap=["rbp", "r13"], register_swap_indexes=swap,
                  target_body_sha256=digest(captured), source_body_sha256=digest(body), comparison=result)
    check_archive(body, report, (HERE / "body.bin").read_bytes(), (HERE / "records.json").read_bytes(),
                  images=(first_image, second_image))
    if write:
        output = ROOT / "work" / HERE.name
        output.mkdir(exist_ok=True)
        (output / "body.bin").write_bytes(body)
        (output / "records.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("live body", digest(body), "swap_remove_full 0x3ed4360 666/666 non-relocation bytes")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
