"""Offline static caller check and differential test of the independent Rust crate."""
import csv
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

if not __debug__:
    raise RuntimeError("run without -O")
packet = Path(__file__).resolve().parent
root = packet.parents[2]
sys.path.insert(0, str(root / "tools"))
from fde_extents import eh_frame_records
from elf_index import sections

binary = (root / "artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(binary).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3912 #115", digest, "capstone", cs.__version__)
secs = {s["name"]: s for s in sections(binary)}
ends = {f["start"]: f["end"] for f in eh_frame_records(binary)[1]}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(name, va, size):
    if isinstance(size, bool) or isinstance(va, bool):
        raise ValueError("read va/size must be int, not bool")
    sec = secs[name]
    off = va - sec["address"]
    assert 0 <= off <= sec["size"] - size
    start = sec["offset"] + off
    return binary[start:start + size]


rel = secs[".rela.dyn"]
slots = {addr: target for addr, kind, target in struct.iter_unpack(
    "<QQq", read(".rela.dyn", rel["address"], rel["size"])) if kind == 8}


def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def body(a, size):
    assert ends[a] == a + size
    data = read(".text", a, size)
    ins = {i.address - a: i for i in md.disasm(data, a)}
    assert sum(i.size for i in ins.values()) == size
    return data, ins


def routes(raw, table, a, ins):
    offsets = [table + d - a for d, in struct.iter_unpack("<i", raw)]
    assert all(off in ins for off in offsets)
    scalar = {i for i, off in enumerate(offsets) if off == 0x92}
    if scalar != {0, 0xe0, 0xc0, 0xc2, 0xc3, *range(0xca, 0xd4)}:
        raise ValueError("scalar destinations changed")
    return scalar


cases, expected = [], []
seen = set()
different = 0
source = packet.parent / "RE-010-action-msgpack-number-identifier-115/copies.tsv"
for row in csv.DictReader(source.read_text().splitlines(), delimiter="\t"):
    dispatch = int(row["dispatcher"], 16)
    _, helper = body(dispatch, 653)
    assert helper[0x1fd].mnemonic == "lea"
    payload_eof = rip(helper[0x1fd])
    visitor, size = row["visit_u64"].split("+")
    visitor = int(visitor, 16)
    assert any(i.mnemonic == "call" and i.op_str == hex(visitor) for i in helper.values())
    _, visit = body(visitor, int(size))
    assert visit[3].mnemonic == "cmp" and visit[3].op_str.startswith("rsi, ")
    assert visit[7].mnemonic == "ja"
    bound = visit[3].operands[1].imm + 1
    for pair in row["slot_call_sites"].split(","):
        call, a = (int(v, 16) for v in pair.split("@"))
        assert a not in seen
        seen.add(a)
        q, ins = body(a, 1769)
        # Pin the prefix, marker EOF store/jump and return. Check the three
        # variable RIP displacements separately against their actual referents.
        fixed = q[:0x84]+q[0x88:0xa4]+q[0xa8:0xb0]+q[0x309:0x312]+q[0x50d:0x51b]
        assert hashlib.sha256(fixed).hexdigest() == "6dba7402696ba160aceea3ea062b0ad8d17951e2142fa7befed931c70c9c5c2b"
        for off, dest in [(0x19, 0x7d), (0x22, 0x43), (0x3c, 0x4b),
                          (0x41, 0x98), (0x46, 0x302), (0x50, 0x98),
                          (0xab, 0x510), (0x30d, 0x50d)]:
            assert ins[off].operands[0].imm == a + dest
        table, slot, marker_eof = map(rip, [ins[0x81], ins[0xa2], ins[0x302]])
        assert call == a + 0xa2 and slots[slot] == dispatch
        raw = read(".rodata", table, 225 * 4)
        scalar = routes(raw, table, a, ins)
        different += marker_eof != payload_eof
        print(f"{a:#x} table={table:#x} call={call:#x} [{slot:#x}] -> {dispatch:#x} "
              f"marker={marker_eof:#x} payload={payload_eof:#x} N={bound}")
        if a == 0x1af3b70:
            for off, i in ins.items():
                if off < 0xb0 or 0x302 <= off < 0x312 or 0x50d <= off <= 0x51a:
                    print(f"{i.address:x} {i.bytes.hex():16} {i.mnemonic} {i.op_str}".rstrip())
            corrupt = bytearray(raw)
            corrupt[0xcc*4:0xcd*4] = raw[0xc1*4:0xc2*4]
            try:
                routes(corrupt, table, a, ins)
            except ValueError as e:
                print("rejected uint8 -> reserved mutation:", e)
            else:
                raise AssertionError("accepted corrupt table")

        def unsigned(v):
            return f"ok {v}" if v < bound else f"range {v} {bound}"

        cases.append(f"{a} fresh")
        expected.append(f"eof {marker_eof:#x} 0")
        for state, used in [("peek", 0), ("fresh", 1)]:
            for byte in range(256):
                cases.append(f"{a} {state} {byte}")
                if byte < 128:
                    result = unsigned(byte)
                elif byte > ins[0x4e].operands[1].imm:
                    result = f"signed {byte-256}"
                elif byte not in scalar:
                    expected.append("other")
                    continue
                else:
                    result = {192: "unit", 194: "bool 0", 195: "bool 1"}.get(
                        byte, f"eof {payload_eof:#x}")
                expected.append(f"{result} {used}")
            for value in (bound-1, bound):
                cases.append(f"{a} {state} 204 {value} 255")
                expected.append(f"{unsigned(value)} {used+1}")
            cases.append(f"{a} {state} 205 1")
            expected.append(f"eof {payload_eof:#x} {used+1}")

assert len(seen) == 13 and different == 8
build = root / "work/aw07"
build.mkdir(parents=True, exist_ok=True)
lib = build / "libidentifier.rlib"
rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
print(subprocess.check_output(rust[:2]+["-V"], text=True).strip())
subprocess.run(rust + ["--crate-type=lib", "--crate-name=node115_msgpack_number_identifier",
                       root / "src/node115-msgpack-number-identifier/src/lib.rs", "-o", lib], check=True)
subprocess.run(rust + [packet / "probe.rs", "--extern",
                       f"node115_msgpack_number_identifier={lib}", "-o", build / "probe"], check=True)
run = subprocess.run([build / "probe"], input="\n".join(cases)+"\n", text=True,
                     capture_output=True, check=True)
print(run.stderr.strip())
for case, want, got in zip(cases, expected, run.stdout.splitlines(), strict=True):
    assert want == got, (case, want, got)
print(f"{len(seen)} callers, {different} distinct marker vs payload EOF, {len(cases)} matched, 0 mismatches")
