"""RE-011 issue 3917: rebuild the node 115 Bridge2 dvp element writer 0x41abee0, twice.

0x41abee0 is rmp-serde MaybeUnknownLengthCompound::serialize_element for one
(Time, EthEventId) row of Bridge2.dvp. The script compares bytes outside every
rel32 field and checks what each field reaches on both sides: direct callees by
symbol (and FDE size where the callee is the same instance), GOT slots by the
symbol they hold, and the panic Location by file suffix, line and column.
Never runs either ELF."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
PROBE = "bridge_dvp_probe"
START, END = 0x41ABEE0, 0x41AC402
SYMBOL = ("_ZN108_$LT$rmp_serde..encode..MaybeUnknownLengthCompound$LT$W$C$C$GT$$u20$as$u20$"
          "serde_core..ser..SerializeSeq$GT$17serialize_element")
TUP = "_ZN89_$LT$rmp_serde..encode..Tuple$LT$W$C$C$GT$$u20$as$u20$serde_core..ser..SerializeTuple$GT$"
ETH = "_ZN2l11_71_$LT$impl$u20$serde_core..ser..Serialize$u20$for$u20$l1..EthEventId$GT$9serialize"
CALLEES = dict([
    (0x3D50270, ("_ZN3rmp6encode15write_array_len", True)),
    (0x3D50540, ("_ZN3rmp6encode15write_array_len", True)),
    (0x41CFAE0, (TUP + "17serialize_element", True)),
    (0x41CF9B0, (TUP + "17serialize_element", True)),
    (0x41D3F60, (TUP + "3end", False)),
    (0x41D4150, (TUP + "3end", False)),
    (0x3D517E0, ("_ZN3rmp6encode4uint10write_uint", False)),
    (0x3D51450, ("_ZN3rmp6encode4uint10write_uint", False)),
    (0x44D3300, (ETH, False)),
    (0x44D3580, (ETH, False)),
    (0x43BD910, ("_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle", True)),
    (0x63F0A50, ("_Unwind_Resume", False)),
])
GOT = dict([(0x64DF4A0, "_rjem_sdallocx"), (0x64DF520, "_RNvNtNtCs")])
LOCATION = (0x6481FF8, "/src/encode.rs", 525, 17)


def rmp_file(f):
    return f.endswith(LOCATION[1]) and "/rmp-serde" in f


def table(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = dict()
    for name, info, _, _, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and value:
            text = names[name:names.index(0, name)].decode()
            out[value] = (re.sub(r"17h[0-9a-f]{16}E.*$", "", text), size)
    return out


def dynamic(data, secs):
    """Slot address -> addend (RELATIVE) or symbol name (other dynamic relocations)."""
    out = dict()
    dyns = [s for s in secs if s["name"] == ".dynsym"]
    dstr = table(data, secs, ".dynstr") if dyns else b""
    for name in (".rela.dyn", ".rela.plt"):
        if not [s for s in secs if s["name"] == name]:
            continue
        for off, info, add in struct.iter_unpack("<QQq", table(data, secs, name)):
            if info & 0xffffffff == 8:
                out[off] = add
            elif dyns:
                n = struct.unpack_from("<I", table(data, secs, ".dynsym"), 24 * (info >> 32))[0]
                out[off] = dstr[n:dstr.index(0, n)].decode()
    return out


def fields(body, va):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = []
    for i in md.disasm(body, va):
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                out.append((i.address - va + i.disp_offset, "mem", i.address + i.size + op.mem.disp, i.mnemonic))
            elif op.type == X86_OP_IMM and i.mnemonic in ("call", "jmp") and not va <= op.imm < va + len(body):
                require(i.imm_offset == i.size - 4, "rel32 at 0x%x" % i.address)
                out.append((i.address - va + i.imm_offset, "call", op.imm, i.mnemonic))
    return out


def location(data, secs, dyn, va):
    ptr = dyn.get(va)
    if not isinstance(ptr, int):
        ptr = struct.unpack("<Q", read(data, secs, va, 8))[0]
    n, line, col = struct.unpack("<QII", read(data, secs, va + 8, 16))
    return read(data, secs, ptr, n).decode(), line, col


def resolve(data, secs, syms, dyn, kind, dest):
    if kind == "call" and dest in syms:
        return syms[dest]
    if kind == "call":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        for i in md.disasm(read(data, secs, dest, 16), dest):
            if i.mnemonic == "jmp" and i.operands[0].type == X86_OP_MEM and i.operands[0].mem.base == X86_REG_RIP:
                slot = i.address + i.size + i.operands[0].mem.disp
                v = dyn.get(slot, "?")
                return (v, 0) if isinstance(v, str) else syms.get(v, ("?", 0))
        return ("?", 0)
    if dest in dyn:
        v = dyn[dest]
        return syms.get(v, ("?", 0)) if isinstance(v, int) else (v, 0)
    v = struct.unpack("<Q", read(data, secs, dest, 8))[0]
    return syms.get(v, ("?", 0))


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fdes = dict((r["start"], r) for r in eh_frame_records(data, secs)[1])
    require(fdes[START]["end"] == END, "FDE changed")
    body = read(data, secs, START, END - START)
    rows = fields(body, START)
    dyn = dynamic(data, secs)
    for off, kind, dest, _ in rows:
        if kind == "call":
            require(dest in CALLEES, "unexpected target callee 0x%x" % dest)
            require(dest == 0x63F0A50 or dest in fdes, "target callee 0x%x is no FDE" % dest)
        elif dest not in GOT:
            require(dest == LOCATION[0], "unexpected target reference 0x%x" % dest)
            f, line, col = location(data, secs, dyn, dest)
            require(rmp_file(f) and (line, col) == LOCATION[2:], "target Location")
    sizes = dict((d, fdes[d]["end"] - d) for d in CALLEES if d in fdes)
    return body, fdes[START], rows, sizes


def build(path, want, rows, sizes):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release" / PROBE).read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    dyn = dynamic(data, secs)
    hits = [a for a, (n, z) in syms.items() if n == SYMBOL and z == len(want)]
    require(len(hits) == 1, "probe function")
    at = hits[0]
    body = read(data, secs, at, len(want))
    prow = fields(body, at)
    require(len(rows) == len(prow), "field count")
    pairs = dict()
    seen = []
    for (off, kind, dest, mn), (poff, pkind, pdest, pmn) in zip(rows, prow):
        require((off, kind, mn) == (poff, pkind, pmn), "field layout 0x%x" % off)
        if kind == "call":
            name, size = resolve(data, secs, syms, dyn, kind, pdest)
            want_name, same = CALLEES[dest]
            require(name.startswith(want_name), "probe callee at 0x%x: %s" % (off, name))
            require(not same or size == sizes[dest], "probe callee size at 0x%x" % off)
            seen.append(dict(offset=off, target=hex(dest), probe=name, size_checked=same))
        elif dest in GOT:
            name, _ = resolve(data, secs, syms, dyn, kind, pdest)
            require(name.startswith(GOT[dest]), "probe GOT slot at 0x%x: %s" % (off, name))
            seen.append(dict(offset=off, target=hex(dest), probe=name, size_checked=False))
        else:
            f, line, col = location(data, secs, dyn, pdest)
            require(rmp_file(f) and (line, col) == LOCATION[2:], "probe Location %s:%d:%d" % (f, line, col))
            seen.append(dict(offset=off, target=hex(dest), probe="rmp-serde%s:%d:%d" % (LOCATION[1], line, col),
                             size_checked=False))
        require(pairs.setdefault(dest, pdest) == pdest, "one target callee, two probe callees at 0x%x" % off)
    return body, seen


def blank(body, relocs):
    """The body without its rel32 values. The local link orders functions by crate hashes that contain the
    checkout path, so these values change with the path; build() checks what each field reaches."""
    out = bytearray(body)
    for r in relocs:
        out[r["offset"]:r["offset"] + 4] = bytes(4)
    return bytes(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    want, fde, rows, sizes = target()
    relocs = [dict(offset=o, width=4, type=4 if k == "call" else (9 if m == "call" else 2), addend=-4, target_va=d)
              for o, k, d, m in rows]
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, seen = build(Path(tmp) / "first", want, rows, sizes)
        again, _ = build(Path(tmp) / "second", want, rows, sizes)
        require(body == again, "build drift")
    require(compare(body, want, relocs)["relocation_qualified"], "bytes differ")
    stored = body if args.write else (HERE / "body.bin").read_bytes()
    require(blank(body, relocs) == blank(stored, relocs), "drift in body.bin")
    result = compare(stored, want, relocs)
    masked = set(r["offset"] + i for r in relocs for i in range(4))
    rejected = 0
    for off in [o for o in range(len(want)) if o not in masked][::17]:
        bad = bytearray(want)
        bad[off] ^= 1
        require(not compare(body, bad, relocs)["relocation_qualified"], "missed mutation")
        rejected += 1
    for k in range(len(relocs)):
        require(not compare(body, want, relocs[:k] + relocs[k + 1:])["relocation_qualified"], "missing mask")
        rejected += 1
    toml = (HERE / "probe/Cargo.toml").read_text()
    entry = dict(fde=fde, probe_symbol=SYMBOL, body_offset=0, relocations=relocs, fields=seen,
                 target_body_sha256=digest(want), source_body_sha256=digest(stored), comparison=result)
    report = dict(target_sha256=SHA, cargo=CARGO, builds=2, rejected_mutations=rejected,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  profile=toml[toml.index("[profile.release]"):toml.index("[patch.crates-io]")].strip(),
                  functions=dict([(hex(START), entry)]))
    for name, value in [("records.json", (json.dumps(report, indent=2, sort_keys=True) + chr(10)).encode()), ("body.bin", stored)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    print(json.dumps([1, result["bytes"], result["equal_non_relocation_bytes"], result["non_relocation_bytes"]], sort_keys=True))


if __name__ == "__main__":
    main()
