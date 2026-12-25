"""Trace the small-key refusal and compare its actual status with StepFill."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import sys

from capstone import CS_GRP_JUMP

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "re001-18083-skiplist-buffer"))
from resolve import NODE, load, rip

windows = {0x5f08790: 0x5f08a2b, 0x5f07670: 0x5f081cb, 0x61cf670: 0x61cf767}
with contextlib.redirect_stdout(io.StringIO()) as raw:
    blob, c, _ = load(windows, set())
print("RE-001 #18083 node115 short key")
for line in raw.getvalue().splitlines():
    if not line.startswith(("5f0", "61c")):
        print(line)
plt = subprocess.check_output(["objdump", "-d", "--start-address=0x63f0e00",
                               "--stop-address=0x63f0e40", NODE], text=True)
for addr, name in [(0x63f0e00, "__memcpy_chk"), (0x63f0e30, "_Znam")]:
    label = f"{addr:016x} <{name}@plt>:"
    assert label in plt
    print(label)

seen = set()


def route(pc, stop, taken):
    calls = []
    visited = set()
    while pc != stop:
        assert pc not in visited
        visited.add(pc)
        i = c[pc]
        assert i.mnemonic != "ret"
        if i.mnemonic == "call":
            calls.append(pc)
        if i.group(CS_GRP_JUMP) and (pc in taken or i.mnemonic == "jmp"):
            pc = i.operands[0].imm
        else:
            pc += i.size
    assert taken <= visited
    seen.update(visited)
    seen.add(stop)
    return calls


def check(limit, status, guard):
    assert c[0x5f0785b].mnemonic == "ja"
    short = []
    for length in range(128):
        if length > limit:
            assert route(0x5f07670, 0x5f076de, {0x5f076b1, 0x5f0785b}) == []
        else:
            assert route(0x5f07670, 0x5f07847, {0x5f076b1}) == [0x5f078a2]
            short.append(length)
    assert short == list(range(8))
    assert c[0x5f078a2].op_str == "0x61cf670"
    assert route(0x61cf670, 0x61cf71e, {0x61cf6f4}) == [0x61cf6c5, 0x61cf6d7]
    assert c[0x61cf695].op_str == "byte ptr [rdi], sil"
    assert status == 2 and guard == "jne"
    assert route(0x5f0895a, 0x5f088d7, {0x5f089ae, 0x5f08837}) == [
        0x5f08961, 0x5f0896f, 0x5f089ed]
    assert c[0x5f089ed].op_str == "0x5fceda0"
    assert c[0x5f088b7].op_str == "eax, eax"
    assert all(c[a].mnemonic == "ret" for a in (0x5f07847, 0x61cf71e, 0x5f088d7))


args = [c[0x5f07858].operands[1].imm, c[0x5f0789a].operands[1].imm,
        c[0x5f08837].mnemonic]
check(*args)
for a in sorted(seen):
    i = c[a]
    print(f"{a:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())
a = rip(c[0x5f07876])
n = c[0x5f07882].operands[1].imm
detail = blob[a:a+n]
assert (a, n, detail) == (0x95fa40, 45, b"Memtable entry internal key length too short.")
print(hex(a), n, detail.hex(), detail)
print("0..7 status 2, 8..127 continue to 0x5f076de")
for index, bad in enumerate([8, 0, "je"]):
    altered = args.copy()
    altered[index] = bad
    try:
        check(*altered)
    except AssertionError:
        print("rejected altered premise", altered)
    else:
        raise AssertionError(altered)

model = Path("tools/memtable_iterator_step_fill_115.py")
digest = hashlib.sha256(model.read_bytes()).hexdigest()
assert digest in ("a33e619260223998f60792fea7a1eae54d9ad70a7e7f9c87d44828411aaca5ba",
                  "d72f81b975fe2f8e7026e19e5d826f81e97d4546c3ece89466a6253e52587886",
                  "851776cd801465e374f7a397f4f3aa42445e3bf4e7141965295d9904780f7edf")
StepFill = runpy.run_path(str(model))["StepFill"]
print("model", digest)
for width in (1, 2, 4, 8):
    def unexpected():
        raise AssertionError("provider reached")

    m = StepFill(width=width, inner_advance=lambda: None, inner_valid=lambda: True,
                 reader=lambda: (args[1], 0, detail), report=lambda: None,
                 default_buffer=unexpected)
    result = m.run()
    assert result == (False, None) and m.reported == [detail]
    assert m.events == ["inner_advance", "inner_valid", "reader", "report"]
    print(width, result, m.events)
