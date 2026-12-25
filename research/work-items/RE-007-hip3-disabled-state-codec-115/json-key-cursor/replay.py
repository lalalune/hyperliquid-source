"""Bounded static CFG model. Only the independently compiled Rust probe runs."""
from collections import Counter
import hashlib
from pathlib import Path
import subprocess as sp
import sys

import capstone as cs

sys.path.insert(0, "tools")
import hip3_disabled_state_codec_115 as h

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == h.SHA115
img = h.Image(data)
fde = {f["start"]: f["end"] for f in h.fde_extents.fde_extents(data)[1]}
print("RE-010 #3920 Linux x86-64", h.SHA115, "capstone", cs.__version__)
print(sp.check_output(["rustc", "--version"], text=True).strip())
work = Path("work/regkey")
work.mkdir(parents=True, exist_ok=True)
probe = Path(__file__).with_name("probe.rs")
src = Path("src/node115-hip3-disabled-state-codec/src/lib.rs")
print("lib.rs", hashlib.sha256(src.read_bytes()).hexdigest())
cases = [b"", b" \t\n\r", b'"', b'"Na"', b'"Na" ', b'"M" ?',
         b'"bad', b'"\xff":', b'"Na"\t: null', b' "UserDisabled":',
         b'"ValidatorDisabled":', b'"m":', b'"":', b'"NaX":']
for i in range(256):
    cases += [bytes([i]) + b'"Na":', b'"m"' + bytes([i]) + b':rest']
wire = "".join(x.hex() + "\n" for x in cases)
out = []
for opt in ("0", "3"):
    flags = ["rustc", "--edition=2021", "-Copt-level=" + opt]
    lib = work / "libcodec.rlib"
    sp.run(flags + ["--crate-name=codec", "--crate-type=rlib", src, "-o", lib], check=True)
    sp.run(flags + [probe, "--extern", f"codec={lib}", "-o", work / "probe"], check=True)
    out.append(sp.check_output([work / "probe"], input=wire, text=True).splitlines())

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
decoder = img.relative_addends([0x64e08f8])[0x64e08f8][1]
print("decoder slot 0x64e08f8", hex(decoder), hex(fde[decoder]))
for start, visitor, pool, helper, syntax, position in [
        (0x1df0260, 0x2b954f0, 0x644cbe8, 0x2cf1360, 0x1d75420, 0x2cf8390),
        (0x3f7d8b0, 0x4446dd0, 0x648a5b8, 0x45a8fe0, 0x3ef1a90, 0x4671240)]:
    raw = img.read(start, fde[start]-start)
    code = {i.address-start: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in code.values()) == len(raw) == 385
    print("FDE", hex(start), hex(fde[start]), raw.hex())
    for off, i in code.items():
        print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())
    assert start+0x96+code[0x90].disp == 0x64e08f8
    for off, dest in [(0xaf, visitor), (0x10d, syntax), (0x17a, position)]:
        assert code[off].mnemonic == "call" and code[off].operands[0].imm == dest
        print("call", hex(start+off), hex(dest), hex(fde[dest]))
    jump = {k: i.operands[0].imm-start for k, i in code.items()
            if i.mnemonic.startswith("j")}
    assert all(v in code for v in jump.values())
    assert [jump[k] for k in (0x1c, 0xca, 0x63)] == [0xff]*3
    assert [jump[k] for k in (0x9f, 0xb9)] == [0x174, 0x16f]
    assert [jump[k] for k in (0x61, 0xfd)] == [0x3a, 0xda]

    def imm(off):
        return code[off].operands[1].imm

    def model(b, mask=imm(0x30), colon=imm(0x11b)):
        # Collapse the two count-to-end loops into byte indices.
        cur = 0
        for limit, above, clear, mismatch, token in [
                (0x3f, 0x43, 0x4d, 0x6c, imm(0x68)),
                (0xdf, 0xe3, 0xe9, 0x11f, colon)]:
            while cur < len(b) and b[cur] <= imm(limit) and mask >> b[cur] & 1:
                cur += 1
            if cur == len(b):
                return f"err{imm(jump[0x1c])} {cur}"
            if b[cur] > imm(limit):
                err = jump[above]
            elif b[cur] != token:
                assert jump[clear] == mismatch - 4
                err = jump[mismatch]
            else:
                cur += 1
                if limit == 0xdf:
                    return f"ok{tag} {cur}"
                # Shared decoder contract for these fixtures only.
                end = b.find(b'"', cur)
                if end < 0:
                    return f"decoder {len(b)}"
                name, cur = b[cur:end], end+1
                try:
                    name.decode()
                except UnicodeError:
                    return f"decoder {cur}"
                (status, tag, _, _), _ = h.run_visitor(
                    img, visitor, "str", "result", "disabled_state",
                    {helper: h.unknown_ptr_stub}, {helper: "unknown_variant_result"},
                    name, pool)
                if status != "ok":
                    return f"unknown {cur}"
                continue
            if err == 0x13f:
                err = 0x144 if b[cur] == imm(err) else jump[0x142]
            return f"err{imm(err)} {cur}"

    expected = [model(b) for b in cases]
    assert expected == out[0] == out[1]
    print("O0 and O3 status+cursor", len(expected), Counter(x.split()[0] for x in expected))
    for b, row in list(zip(cases, expected))[:14]:
        print(repr(b), row)
    for mutation in ({"mask": imm(0x30) ^ (1 << 9)}, {"colon": ord(";")}):
        diff = sum(model(b, **mutation) != row for b, row in zip(cases, expected))
        assert diff > 0
        print("rejected", mutation, "mismatches", diff)
