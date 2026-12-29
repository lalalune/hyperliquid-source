"""RE-010 #3920. Reuse the authenticated table projection and linked Rust witness."""
import contextlib
import io
import json
import runpy
import struct
import subprocess
from hashlib import sha256
from pathlib import Path

if not __debug__:
    raise RuntimeError("requires assertions")
tables = Path(__file__).resolve().parents[1] / "handler-tables"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    env = runpy.run_path(str(tables / "compare.py"))
assert log.getvalue() == (tables / "offline.log").read_text(encoding="utf-8")
print("RE-010 #3920", env["digest"], "handler-tables replay exact")
read, fdes, md, dyn = (env[k] for k in ("read", "fdes", "md", "dyn"))
q = Path("research/work-items/RE-005-node115-wire-high-order-drop")
src = (q / "bodies.bin").read_bytes()
records = json.loads((q / "records.json").read_text(encoding="utf-8"))
r = records["records"][0]
assert records["target_sha256"] == env["digest"]
assert len(src) == 61 and sha256(src).hexdigest() == r["source_body_sha256"]
print(r["symbol"], hex(r["source_va"]), sha256(src).hexdigest(), src.hex())
slot, alloc = 0x64df4a0, 0x635de30
assert dyn[slot] == (8, alloc)
assert fdes[alloc] == alloc + 165
allocator = sha256(read(".text", alloc, 165)).hexdigest()
assert allocator == records["allocator"]["target_sha256"]
print("RELATIVE", hex(slot), hex(alloc), allocator)
fields = set()
for rel, dst in zip(r["relocations"], r["destinations"], strict=True):
    off = rel["offset"]
    assert (rel["kind"], rel["width"], rel["addend"], rel["symbol"]) == (9, 4, -4, "_rjem_sdallocx")
    assert dst["offset"] == off and dst["compiled_relative"] == rel["value"] == 520896
    assert r["source_va"] + off + 4 + struct.unpack_from("<i", src, off)[0] == dst["compiled"]
    fields.update(range(off, off+4))
    print("compiled", rel, dst)
assert fields == set(range(24, 28)) | set(range(55, 59))


def compare(base, body):
    assert len(body) == len(src)
    for off in (24, 55):
        assert base + off + 4 + struct.unpack_from("<i", body, off)[0] == slot
    assert all(x == y or i in fields for i, (x, y) in enumerate(zip(src, body)))


def show(start, stop):
    raw = read(".text", start, stop-start)
    seq = list(md.disasm(raw, start))
    assert sum(i.size for i in seq) == len(raw)
    for i in seq:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    return {i.address-start: i for i in seq}


for base in (0x2c9a9e0, 0x5636640):
    raw = read(".text", base, fdes[base]-base)
    compare(base, raw)
    diff = [k for k in range(61) if src[k] != raw[k]]
    print("FDE", hex(base), hex(fdes[base]), sha256(raw).hexdigest(),
          "raw", 61-len(diff), "of 61 diff", diff, "outside fields 53/53")
    helper = show(base, fdes[base])
    for k in range(61):
        bad = bytearray(raw)
        bad[k] ^= 1
        try:
            compare(base, bad)
        except AssertionError:
            continue
        raise AssertionError(k)
    print("rejected 61/61 single-byte mutations including both displacements")

for base, dest in zip(env["bases"], [0x2c9a9e0, 0x5636640, 0x5636640]):
    print("caller", hex(base), hex(fdes[base]))
    code = {}
    for lo, hi in [(0x1e6, 0x1f3), (0x4dc, 0x509), (0x5fd, 0x605),
                   (0x700, 0x74b), (0xc8e, 0xcce), (0xe5b, 0xe6d)]:
        code.update({lo+k: v for k, v in show(base+lo, base+hi).items()})
    assert code[0x5ff].operands[0].imm == base+0x700
    assert code[0xe63].operands[0].imm == dest
    assert code[0xe5b].op_str == "rdi, [rsp + 0x150]"
    assert code[0x1e8].disp + base + 0x1ee == slot
    assert [code[o].mnemonic for o in (0x734, 0xcb7, 0xc99)] == ["je", "jle", "je"]
    assert all(code[o].operands[0].imm == base+0x1e6 for o in (0x746, 0xcc9, 0xca7))

# Generate Rust checks from the decoded branch predicates and size operands.
source = Path("src/node115-dex-registry-user-switch/tests/miss.rs")
driver = source.read_text(encoding="utf-8") + """
fn main() {
    let check = |words, expected: &[(u64,u64,u32)], tags| {
        let mut events = Vec::new();
        assert_eq!(miss(&words, |p,s,f| events.push((p,s,f))), Some(tags));
        assert_eq!(events, expected, "{words:?}");
    };
"""
tags = (code[0x707].operands[1].imm, code[0x700].operands[1].imm)
sign = 1 << 63
mask = 2*sign-1
limits = (0, 1, 7, sign-1, sign, sign+1, mask)
cases = []


def add(words, events):
    print("input", words, "tags", tags, "calls", events)
    cases.append(f"check({words}, &{events}, {tags});")


for selector, branch, shift in [(3, 0x734, 0x742), (4, 0xcb7, 0xcc5), (6, 0xc99, None)]:
    for n in limits:
        skip = n == 0 or (code[branch].mnemonic == "jle" and n >= sign)
        size = (n << (code[shift].operands[1].imm if shift else 0)) & mask
        add([sign+selector, n, 80, 9, 96], [] if skip else [(80, size, 0)])
assert [helper[k].mnemonic for k in [0x23, 0x26, 0x28]] == ["neg", "jo", "jae"]
for n in limits[:4]:
    for m in limits:
        calls = []
        if n:
            calls.append((80, n * helper[0x10].operands[2].imm & mask, 0))
        overflow, carry = m == sign, m != 0
        if not overflow and carry:
            calls.append((96, (m << helper[0x2e].operands[1].imm) & mask, 0))
        add([n, 80, 0, m, 96], calls)
out = Path("work/i3920/miss-cases")
subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
                "-", "-o", out], input=(driver+"\n".join(cases)+"}\n").encode(), check=True)
subprocess.run([out], check=True)
print("Rust traces passed", len(cases))
