"""Offline differential for the BOLE user ring. Run from the repo root."""
import hashlib
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

import capstone as cs

sys.path.insert(0, "tools")
import bole_user_reply115 as b

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
crate = Path("src/node115-bole-user-reply")
target = Path("work/ev5build")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = b.load_image(expected=digest)
print("node #115", digest, "capstone", cs.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
print("lib.rs", hashlib.sha256((crate / "lib.rs").read_bytes()).hexdigest())
entry, search = 0x38E5D00, 0x455B7B0
assert image.relative()[0x646E738] == entry
print("RELATIVE 0x646e738 ->", hex(entry))
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
for start, end in [(entry, 0x38E64AC), (search, 0x455B8CC)]:
    assert image.exact_fde(start) == (start, end)
    raw = image.blob[image.offset(start):image.offset(end)]
    rows = {r.address: r for r in decoder.disasm(raw, start)}
    assert sum(r.size for r in rows.values()) == end - start
    branches = 0
    for va, row in rows.items():
        if row.group(cs.CS_GRP_JUMP):
            assert row.operands[0].type == cs.CS_OP_IMM
            assert row.operands[0].imm in rows
            branches += 1
        if start == search:
            assert not row.group(cs.CS_GRP_CALL)
    print(f"FDE {start:#x}..{end:#x}", len(raw), "bytes", len(rows),
          "insns", branches, "local jumps", hashlib.sha256(raw).hexdigest())
    if start == entry:
        call = rows[0x38E616D]
        assert call.mnemonic == "call" and call.operands[0].imm == search
    for va, row in rows.items():
        if (0x38E6162 <= va <= 0x38E61A6 or 0x38E61CC <= va <= 0x38E61DB
                or va in (search, 0x455B7D9, 0x455B7F2, 0x455B820, 0x455B84A,
                          0x455B890, 0x455B8A5, 0x455B8B3)):
            print(f"{va:x} {row.bytes.hex()} {row.mnemonic} {row.op_str}")


def harness(patches=None):
    h = b.Harness(image, patches)
    del h.machine.calls[search]
    h.machine.real |= {search}
    return h


def sample(h, cap, head, keys, token, gas):
    value = (token, b.E14 + token, token ^ b.TOP, 2 * b.E14 + 1)
    case = b.Case("ring", input_len=64, gas=gas, count=b.TOP,
                  parse=("ok", token), keys=[token], rec=(b.E14 + 1, b.E14 - 1),
                  umap=("ring", cap, head), umap_keys=keys, value=value)
    layout, before, after, events, _, panic = h.run(case)
    assert not panic
    offset = layout.user_at[case.addr] - b.HEAP_BASE
    c, buf, pos, length = struct.unpack_from("<4Q", before, offset)
    assert (c, pos, length) == (cap, head, len(keys))
    data = struct.unpack_from(f"<{5*c}Q", before, buf - b.HEAP_BASE)
    line = " ".join(map(str, [c, pos, length, token, gas, *data]))
    kind, words = b.classify(after, events, panic)
    if kind == "reply":
        at = b.ALLOCS - b.HEAP_BASE
        result = f"reply {words[4]} " + after[at:at + 128].hex()
    elif kind == "code 0xfa via fmt_a":
        result = "code 0xfa"
    elif kind == "code 0xf1 via fmt_b":
        result = "code 0xf1"
    else:
        assert kind == "out of gas", (kind, token)
        result = kind
    return line, result


def cases():
    for cap in (1, 3, 7, 8):
        for head in range(cap):
            for size in range(cap + 1):
                keys = list(range(1, size * 2, 2))
                for token in range(2 * size + 1):
                    yield cap, head, keys, token, 7336
    for token in [0, 1, 2**63 - 1, 2**63, b.TOP - 1, b.TOP]:
        yield 5, 3, [0, 2**63, b.TOP - 1], token, 7336
    for gas in (3111, 3112, 7335, 7336):
        for token in (2, 3):
            yield 3, 2, [1, 3], token, gas


subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j2",
                "--release", "--manifest-path", crate / "Cargo.toml",
                "--target-dir", target], check=True)
subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", packet / "probe.rs",
                "--extern", f"node115_bole_user_reply={target}/release/libnode115_bole_user_reply.rlib",
                "-o", target / "probe"], check=True)
h = harness()
fixtures = list(cases())
inputs, expected = zip(*(sample(h, *case) for case in fixtures))
actual = subprocess.check_output([target / "probe"], input="\n".join(inputs) + "\n",
                                 text=True).splitlines()
assert len(actual) == len(expected)
for case, rust, oracle in zip(fixtures, actual, expected):
    assert rust == oracle, (case, rust, oracle)
visited = set(rows) & h.machine.seen
assert search in visited and 0x38E616D in h.machine.seen
print("helper reached", len(visited), "/", len(rows), "unseen",
      [hex(a) for a in sorted(set(rows) - visited)])
print("matched", len(actual), Counter(s.split()[0] for s in actual))
for name, lines in [("fixtures", inputs), ("target", expected), ("rust", actual)]:
    print(name, hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest())
for case, result in zip(fixtures[-8:], expected[-8:]):
    print("token", case[3], "gas", case[4], result)

# Corrupt the equality boundary of the caller's wrap correction in memory.
assert image.blob[image.offset(0x38E6189)] == 0x43
mutant = harness({0x38E6189: 0x47})
line, wrong = sample(mutant, *fixtures[-1])
assert line == inputs[-1] and wrong != actual[-1]
print("rejected cmovae -> cmova at head+index=capacity:", wrong)

# Flip a key bit in physical slot zero of the same wrapped fixture.
fields = inputs[-1].split()
assert fields[:6] == ["3", "2", "2", "3", "7336", "3"]
fields[5] = str(int(fields[5]) ^ 1)
corrupt = subprocess.check_output([target / "probe"], input=" ".join(fields) + "\n",
                                  text=True).strip()
changed, miss = sample(h, 3, 2, [1, 2], 3, 7336)
assert changed.split()[5] == fields[5]
assert corrupt == miss == "code 0xf1" and corrupt != expected[-1]
print("rejected slot zero key 3 -> 2 against original reply, Rust and target:", miss)
