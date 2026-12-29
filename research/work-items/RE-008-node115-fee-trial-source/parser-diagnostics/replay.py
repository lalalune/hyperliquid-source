"""Follow the fee-trial parser's bounds and slice diagnostic edges."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import runpy

previous = Path(__file__).resolve().parents[1] / "linked-slow-parser"
with redirect_stdout(StringIO()) as log:
    base = runpy.run_path(str(previous / "replay.py"))
check = base["check"]
old = (previous / "comparison.log").read_text(encoding="utf-8").splitlines()
new = log.getvalue().splitlines()
# Parent replay independently resolves the call slot to the parser symbol.
check(old[:1] == new[:1] and old[2:] == new[2:], "parser replay")
check(old[1].split()[:3] == new[1].split()[:3] and
      old[1].split()[-1] == new[1].split()[-1], "trial call")
print("previous", old[1])
print("current", new[1])
api, src, target = (base[k] for k in ("api", "src", "target"))
tr, sr, ref, sha = (base[k] for k in ("tr", "sr", "ref", "sha"))
print("RE-004 #3913", api["pin"], "linked parser replay", sha(log.getvalue().encode()))
helpers = {0x1680cbf: "18panic_bounds_check", 0x16817e0: "16slice_index_fail",
           0x1680e80: "9panicking9panic_fmt", 0x1689420: "3impjNtB9_7Display3fmt"}
symbols = {v: base["symbol"](k) for v, k in helpers.items()}
symbols[0x5c826c0] = base["symbol"]("17rust_begin_unwind")
symbols[0x167e9d0], = [tuple(int(n, 16) for n in line.split()[:2])
                       for line in base["symbols"] if line.endswith("12pad_integral")]

def message(first, second):
    def part(s):
        return bytes([len(s)]) + s + b"\xc0"
    return part(first) + part(second) + b"\0"

data = {
    0x4400ef: message(b"index out of bounds: the len is ", b" but the index is "),
    0x447d95: message(b"range start index ", b" out of range for slice of length "),
    0x43dd52: message(b"slice index starts at ", b" but ends at "),
    0x445a7f: message(b"range end index ", b" out of range for slice of length "),
    0x46ea12: "".join(f"{n:02}" for n in range(100)).encode(),
}
links = {0x64e0a98: 0x1689420, 0x64df6b8: 0x1680e80,
         0x64dfa00: 0x167e9d0, 0x64e1f30: 0x5c826c0}
seen = set()
def verify(a, b):
    if a in data:
        expected = data[a]
        return target.get(a, len(expected)) == expected == src.get(b, len(expected))
    dest = links[a]
    return tr[a][:2] == (8, dest) and sr.get(b, ())[:2] == (8, symbols[dest][0])

bodies = api["capture"](list(helpers), {
    0x16817e8: "cmp rdi, rdx", 0x16817eb: "jbe 0x1681828",
    0x1681828: "cmp rsi, rdx", 0x168182b: "ja 0x168186d",
    0x168182d: "cmp rdi, rsi", 0x1681830: "jbe 0x168186d",
}, {})
for va, name in helpers.items():
    raw = bodies[va]
    start, size = symbols[va]
    code, rows = api["decode"](src, start, size)
    print(name, hex(start), size, sha(code), code.hex())
    check(size == len(raw), "extent")
    mask = set()
    for i, j in zip(api["decode"](target, va, size)[1], rows, strict=True):
        check(i.size == j.size and i.address-va == j.address-start, "alignment")
        if "rip" not in i.op_str:
            continue
        check(i.bytes[:-4] == j.bytes[:-4], "instruction")
        a, b = ref(i), ref(j)
        check(verify(a, b) and not verify(a, b ^ 1), "destination or shift control")
        seen.add(a)
        print("disp32", hex(i.address), hex(j.address), i.bytes.hex(), j.bytes.hex(),
              hex(a), hex(b), "shift rejected")
        if a in links:
            print("RELATIVE", hex(links[a]), hex(symbols[links[a]][0]))
        else:
            print("constant", len(data[a]), data[a].hex())
        end = i.address - va + i.size
        mask.update(range(end-4, end))
    def delta(body):
        return {n for n, (a, b) in enumerate(zip(raw, body, strict=True)) if a != b}
    check(not delta(code)-mask, "raw mismatch")
    for n in set(range(size))-mask:
        changed = bytearray(code)
        changed[n] ^= 1
        check(delta(changed)-mask == {n}, "body control")
    print("metrics va raw_equal size masked outside_diff flips_rejected",
          hex(va), size-len(delta(code)), size, len(mask), 0, size-len(mask))
check(seen == data.keys() | links.keys(), "incomplete references")
