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


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fde, = [r for r in eh_frame_records(data, secs)[1] if r["start"] == START]
    require(fde["end"] == END, "FDE changed")
    body = read(data, secs, START, END - START)
    return body, fde, stream(body, START, data, secs)


def build(path):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "harness/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release" / BIN).read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    (va, (name, size)), = [(v, x) for v, x in syms.items() if SYMBOL in x[0]]
    body = read(data, secs, va, size)
    return body, stream(body, va, data, secs, syms)


def main():
    write = "--write" in sys.argv
    captured, fde, (tins, tpads) = target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, (pins, ppads) = build(Path(tmp) / "first")
        second, _ = build(Path(tmp) / "second")
        require(body == second, "build drift")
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
    toml = (HERE / "harness/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, fde=fde, cargo=CARGO, status="partial", builds=2,
                  profile=toml[toml.index("[profile.release]"):toml.index("[patch")].strip(),
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  callees=dict((hex(k), v) for k, v in sorted(CALLEES.items())),
                  got=dict((hex(k), v) for k, v in sorted(GOT.items())),
                  target_padding_insns=tpads, rebuild_padding_insns=ppads,
                  register_swap=["rbp", "r13"], register_swap_indexes=swap,
                  target_body_sha256=digest(captured), source_body_sha256=digest(body), comparison=result)
    for name, value in [("records.json", (json.dumps(report, indent=2) + "\n").encode()), ("body.bin", body)]:
        path = HERE / name
        if write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
