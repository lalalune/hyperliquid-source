"""Resolve the four price-shift windows against a fresh offline ThinLTO object."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs

if not __debug__:
    raise SystemExit("assertions required")
sys.path.insert(0, "tools")
from fde_extents import fde_extents, sections

BASE = Path(__file__).resolve().parents[1]
EDGES = {0x2891cb0: 0x2892150, 0x2891e00: 0x2891f50,
         0x5a00e70: 0x5a01110, 0x5a00fc0: 0x5a01310}
SLOT, ROUND = 0x64e1890, 0x63efe40
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def sha(b):
    return hashlib.sha256(b).hexdigest()


def output(*args):
    return subprocess.check_output(args, text=True).splitlines()


def rebuild(directory):
    subprocess.run(["cargo", "build", "--manifest-path", BASE / "harness/Cargo.toml",
                    "--release", "--offline", "--locked", "--target", "x86_64-unknown-linux-gnu",
                    "--target-dir", directory], check=True,
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"))
    objects = Path(directory).rglob("*bin*l1*.rcgu.o.rcgu.o")
    obj, = [f for f in objects if b"apply_relative_diff_checked_" in f.read_bytes()
            and any("apply_relative_diff_checked_" in s and ".text." in s
                    for s in output("objdump", "-h", f))]
    data = obj.read_bytes()
    parts = {}
    for line in output("objdump", "-h", obj):
        cols = line.split()
        if cols and cols[0].isdigit():
            off, size = int(cols[5], 16), int(cols[2], 16)
            parts[cols[1]] = data[off:off+size]
    constants = {}
    for line in output("objdump", "-t", obj):
        if ".LCPI" in line:
            pos, _, section, _, name = line.split()
            width = int(section.removeprefix(".rodata.cst"))
            start = int(pos, 16)
            constants[name] = parts[section][start:start+width]
    rels = {}
    for line in output("objdump", "-r", obj):
        if line.startswith("RELOCATION RECORDS"):
            section = line.split("[")[1].split("]")[0]
            rels[section] = []
        elif "R_X86_64_" in line and "apply_relative_diff_" in section:
            pos, kind, value = line.split()
            name, addend = value.rsplit("-", 1)
            assert int(addend, 16) == 4
            rels[section].append((int(pos, 16), kind, name))
    return {len(body): (body, rels[name], constants) for name, body in parts.items()
            if "apply_relative_diff_" in name}


def audit(start, code, candidate, target, slot_target, verbose=False):
    body, rels, constants = candidate
    assert len(body) == len(code) and len(rels) == 10
    decoded = list(md.disasm(code, start))
    assert sum(i.size for i in decoded) == len(code)
    sites = {i.address + i.size - start - 4: i for i in decoded}
    masked = bytearray(code)
    counts = [0, 0, 0]
    for pos, kind, name in rels:
        ins = sites[pos]
        end = ins.address + ins.size
        dest = end + struct.unpack_from("<i", code, pos)[0]
        masked[pos:pos+4] = bytes(4)
        detail = ""
        if kind == "R_X86_64_PLT32":
            assert ins.mnemonic == "call" and ins.imm_size == 4
            assert "10px_divisor" in name and dest == EDGES[start]
            counts[2] += 1
        else:
            mem, = [o for o in ins.operands if o.type == cs.x86.X86_OP_MEM]
            assert mem.mem.base == cs.x86.X86_REG_RIP and ins.disp_offset + 4 == ins.size and end + ins.disp == dest
            if kind == "R_X86_64_PC32":
                literal = constants[name]
                assert len(literal) == mem.size and dest < 0x1418254
                assert target[dest:dest+mem.size] == literal
                detail = literal.hex()
                counts[0] += 1
            else:
                assert kind == "R_X86_64_GOTPCREL" and name == "round"
                assert ins.mnemonic == "call" and dest == SLOT and slot_target == ROUND
                counts[1] += 1
        if verbose:
            print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, kind, name, hex(dest), detail or "-")
    assert counts == [8, 1, 1] and masked == body


def reject(*args):
    try:
        audit(*args)
    except AssertionError:
        return
    raise ValueError("accepted corruption")


target = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(target) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #115", sha(target), sys.version.split()[0], cs.__version__)
for tool in ("rustc", "cargo", "objdump"):
    print(output(tool, "--version")[0])
_, fdes, _ = fde_extents(target)
ends = {f["start"]: f["end"] for f in fdes if f["section"] == ".text"}
rela, = [s for s in sections(target) if s["name"] == ".rela.dyn"]
off = rela["offset"]
slot, = [(k, a) for v, k, a in struct.iter_unpack("<QQq", target[off:off+rela["size"]]) if v == SLOT]
assert slot == (8, ROUND)
coverage = json.loads(Path("research/catalogue/byte-coverage.json").read_text(encoding="utf-8"))
round_row, = [w for w in coverage["windows"] if w["id"] == "node115-std-63efe40"]
assert round_row["raw_equal"] and ends[ROUND] == round_row["end"]
assert sha(target[ROUND-4096:ends[ROUND]-4096]) == round_row["target_body_sha256"]
print("RELATIVE", hex(SLOT), hex(ROUND), round_row["label"], round_row["target_body_sha256"])
with tempfile.TemporaryDirectory(dir="work") as temp:
    a, b = [rebuild(Path(temp) / n) for n in ("a", "b")]
    assert a == b
    for start, helper in EDGES.items():
        code = target[start-4096:ends[start]-4096]
        candidate = a[len(code)]
        prior, = [w for w in json.loads((BASE / "windows.json").read_text(encoding="utf-8"))["windows"]
                  if w["start"] == start]
        assert sha(candidate[0]) == prior["source"]["body_sha256"]
        assert sha(code) == prior["target_body_sha256"]
        print(hex(start), hex(ends[start]), sha(code), sha(candidate[0]), "callee", hex(helper), hex(ends[helper]))
        audit(start, code, candidate, target, slot[1], True)
        for pos in (0, 24, 75, 228):
            bad = bytearray(code)
            bad[pos] ^= 1
            reject(start, bad, candidate, target, ROUND)
        reject(start, code, candidate, target, ROUND+1)
        body, rels, constants = candidate
        corrupt = dict(constants)
        corrupt[rels[0][2]] = bytes(16)
        reject(start, code, (body, rels, corrupt), target, ROUND)
print("PASS builds=2 callers=4 constant_reads=32 round_edges=4 divisor_destinations=4 corruptions_rejected=24")
