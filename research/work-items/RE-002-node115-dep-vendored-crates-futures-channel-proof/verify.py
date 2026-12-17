"""Run from repo root. No node execution or network."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
sha = lambda x: hashlib.sha256(x).hexdigest()
path = Path("artifacts/node/115/hl-node")
b = path.read_bytes()
assert sha(b) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node", sha(b), "capstone", cs.__version__)
elf = ELFFile(path.open("rb"))
text = elf.get_section_by_name(".text")
bias = text["sh_addr"] - text["sh_offset"]
assert bias == 4096
dyn = elf.get_section_by_name(".rela.dyn")
rel = {a: v for a, t, v in struct.iter_unpack("<QQq", dyn.data()) if t == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
wave = Path(__file__).resolve().parent.parent / "RE-002-node115-zforks-wave3-byte-matches"
records = {r["start"]: r for r in json.loads((wave / "records.json").read_text())["records"]}
source = (wave / "bodies.bin").read_bytes()


def code(a, size):
    return b[a-bias:a-bias+size]


def frame(f):
    # #115 .eh_frame pcrel sdata4. Cross-check the decoded range with .eh_frame_hdr.
    _, cie, delta, size = struct.unpack_from("<IIiI", b, f)
    start = f + 8 + delta
    assert 0xca6ed8 <= f + 4 - cie < f < 0x1418254
    assert struct.unpack_from("<I", b, f+8-cie)[0] == 0
    assert headers[start] == f
    ins = list(md.disasm(code(start, size), start))
    assert ins[-1].address + ins[-1].size == start + size
    return start, size, ins


hdr = elf.get_section_by_name(".eh_frame_hdr")
h = hdr["sh_addr"]
assert hdr.data()[:4] == bytes.fromhex("011b033b")
headers = {h+a: h+f for a, f in struct.iter_unpack("<ii", hdr.data()[12:])}
msg = b"cannot clone `Sender` -- too many outstanding senders"
prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/futures-channel/src/"
locations = {}
for slot, dest in rel.items():
    if b.startswith(prefix, dest):
        length, line, col = struct.unpack_from("<QII", b, slot-8192+8)
        name = b[dest+len(prefix):dest+length].decode()
        locations[slot] = (name, line, col)
for name in sorted({x[0] for x in locations.values()}):
    coords = [(l, c) for n, l, c in locations.values() if n == name]
    print(name, len(coords), sorted(set(coords)))
assert len(set(locations.values())) == 14

offsets = [92, 164, 171, 182, 198, 207, 213, 220, 226, 244, 252, 258]
got = {92: 0x6355830, 182: 0x1680e60, 198: 0x141e251, 213: 0x1681e40,
       226: 0x1681da0, 258: 0x1680cab}
lines = {171: (911, 17), 207: (1321, 9), 220: (916, 24)}


def resolve(a, body, drop):
    fields = {}
    for i in md.disasm(body, a):
        if i.disp_size == 4 and any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                                    for o in i.operands):
            fields[i.address-a+i.disp_offset] = i.address+i.size+i.disp
        if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
            fields[i.address-a+i.imm_offset] = i.operands[0].imm
    assert list(fields) == offsets
    for off, va in fields.items():
        if off in lines:
            assert locations.get(va) == ("mpsc/mod.rs", *lines[off]), "wrong source location"
        elif off == 164:
            assert b.startswith(msg, va)
        elif off == 252:
            assert va == 0x63f0a50
            j = next(md.disasm(code(va, 6), va))
            assert j.mnemonic == "jmp" and va+6+j.disp == 0x64ee178
        else:
            assert rel[va] == (drop if off == 244 else got[off])
    return [hex(rel[x] if k in got or k == 244 else x) for k, x in fields.items()]


plt = elf.get_section_by_name(".rela.plt")
assert any(r["r_offset"] == 0x64ee178 and
           elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
           for r in plt.iter_relocations())
cases = [
    (0x15e8cd0, 0x15cdd71, 0x15c2db0),
    (0x1715720, 0x173c842, 0x15c2db0),
    (0x2a1a100, 0x2b74643, 0x15c2db0),
    (0x2e69a50, 0x2e73789, 0x2e6f210),
]
for a, site, drop in cases:
    _, size, ins = frame(headers[a])
    r = records[a]
    assert size == 262 and a+size == r["end"]
    body = code(a, size)
    src = source[r["source_offset"]:r["source_offset"]+size]
    assert sha(body) == r["target_body_sha256"] and sha(src) == r["source_body_sha256"]
    assert [(x["offset"], x["width"]) for x in r["relocations"]] == [(o, 4) for o in offsets]
    diffs = [k for k in range(size) if body[k] != src[k]]
    assert diffs and all(any(o <= k < o+4 for o in offsets) for k in diffs)
    by = {i.address-a: i for i in ins}
    assert by[67].mnemonic == "lock cmpxchg" and by[73].mnemonic == "jne"
    assert by[73].operands[0].imm == a+32
    assert by[0xa0].mnemonic == "ret" and by[0xe9].mnemonic == "lock dec"
    print(hex(a), "diff offsets", *diffs)
    print("resolved", *resolve(a, body, drop))
    caller, length, seq = frame(headers[max(x for x in headers if x <= site)])
    k = next(k for k, i in enumerate(seq) if i.address == site)
    assert seq[k].mnemonic == "call" and seq[k].operands[0].imm == a
    guard = next(i for i in seq[k-5:k] if i.mnemonic == "cmp")
    branch = seq[seq.index(guard)+1]
    assert guard.operands[1].imm == 2 and branch.mnemonic == "je"
    assert site < branch.operands[0].imm in {i.address for i in seq}
    assert seq[k+1].mnemonic == "movups" and seq[k+3].mnemonic == "movzx"
    assert seq[k+3].disp == seq[k+1].disp + 16
    print("caller", hex(caller), length, hex(site), guard.op_str, branch.op_str,
          seq[k+1].op_str, seq[k+3].op_str)

for drop, amount in [(0x15c2db0, 8), (0x2e6f210, 48)]:
    _, size, seq = frame(headers[drop])
    load = next(i for i in seq if i.mnemonic == "mov" and i.disp == 24)
    free = next(i for i in seq if i.mnemonic == "call")
    arg = next(i for i in seq if i.op_str.startswith("esi, "))
    slot = next(i for i in seq if i.op_str.startswith("r14, qword ptr [rip"))
    assert free.op_str == "r14" and arg.operands[1].imm == amount
    assert load.address < arg.address < free.address
    assert rel[slot.address+slot.size+slot.disp] == 0x635de30
    if amount == 48:
        assert any(i.mnemonic == "call" and i.op_str == "0x2e69210" for i in seq)
        assert any(i.op_str == "r12, qword ptr [r15 + 0x28]" for i in seq)
    print("cleanup", hex(drop), size, load.op_str, arg.op_str,
          "r14 =", hex(rel[slot.address+slot.size+slot.disp]))

# Redirect the capacity panic to the real add-overflow location inside a masked field.
a, _, drop = cases[-1]
body = code(a, 262)
bad = bytearray(body)
struct.pack_into("<i", bad, 171, struct.unpack_from("<i", body, 220)[0] + 49)
try:
    resolve(a, bad, drop)
except AssertionError as e:
    assert str(e) == "wrong source location"
    print("rejected masked redirect 911 -> 916")
else:
    raise AssertionError("accepted redirect")


def rebuild(cache, tmp):
    import subprocess
    import tarfile

    pins = {
        "futures-channel-0.3.31": "2dff15bf788c671c1934e366d07e30c1814a8ef514e1af724a602e8a2fbe1b10",
        "futures-channel-0.3.32": "07bbe89c50d7a535e539b8c17bc0b49bdb77747034daa8087407d655f3f7cc1d",
        "futures-core-0.3.31": "05f29059c0c2090612e8d742178b0580d2dc940c837851ad723096f87af6663e",
    }
    for name, digest in pins.items():
        archive = cache / (name + ".crate")
        assert sha(archive.read_bytes()) == digest
        with tarfile.open(archive) as tf:
            tf.extractall(tmp, filter="data")
    tokens = {
        352: "assert!(buffer", 571: "assert!(", 589: "unwrap()", 662: "unwrap()",
        911: 'panic!("' + msg.decode(), 916: "curr + 1", 985: "unwrap().notify",
        1049: "unwrap().notify", 1087: "unwrap().recv_task", 1115: "unwrap().state",
        1321: "MAX_CAPACITY - self.buffer", 123: "assert!((*tail).value.is_none",
        124: "assert!((*next).value.is_some", 130: "assert!(slot.is_none",
    }
    for version in ("0.3.32", "0.3.31"):
        root = tmp / ("futures-channel-" + version) / "src"
        misses = []
        for file, line, col in sorted(set(locations.values())):
            row = (root / file).read_text().splitlines()[line-1]
            if not row[col-1:].startswith(tokens[line]):
                misses.append(line)
        print(version, "token misses", misses)
        if version == "0.3.31":
            assert not misses
        else:
            assert {911, 916, 1321} <= set(misses)
    with (root / "mpsc/mod.rs").open("a") as f:
        f.write("""
/// Instantiate the private Clone implementation for offline object comparison.
#[allow(private_interfaces)]
#[no_mangle]
pub fn probe(x: &BoundedSenderInner<u64>) -> BoundedSenderInner<u64> { x.clone() }
""")
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    flags = rust + ["--edition=2018", "--crate-type=rlib", "-Copt-level=3",
                    "-Coverflow-checks=yes", "--cfg", 'feature="std"', "--cfg", 'feature="alloc"']
    subprocess.run(flags + ["--crate-name", "futures_core", "futures-core-0.3.31/src/lib.rs"],
                   cwd=tmp, check=True)
    subprocess.run(flags + ["--emit=obj", "--crate-name", "futures_channel",
                   "futures-channel-0.3.31/src/lib.rs", "--extern", "futures_core=libfutures_core.rlib"],
                   cwd=tmp, check=True)
    with (tmp / "futures_channel.o").open("rb") as fp:
        probe = ELFFile(fp).get_section_by_name(".text.probe").data()
    # Through the Arc increment, before the first branch encoding size change.
    for start, _, _ in cases:
        d = [j for j, (x, y) in enumerate(zip(probe[:79], code(start, 79))) if x != y]
        assert len(probe) == 277 and d == [41, 52, 59]
    print("probe", len(probe), sha(probe), "four prefix comparisons 79 bytes, differing offsets", d)


if len(sys.argv) > 1:
    import tempfile
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        rebuild(Path(sys.argv[1]), Path(tmp))
