"""Compare width-zero inline failure after the provider callback, RE-001 #18083."""
import contextlib
import hashlib
import io
import runpy
import sys
from pathlib import Path

with contextlib.redirect_stdout(io.StringIO()):
    proof = runpy.run_path(str(Path(__file__).with_name("long.py")))
prior = proof["prior"]
c = proof["c"]
seen = prior["seen"]
seen.clear()
calls = proof["route"](0x5f087ee, 0x5f088d7, set())
assert calls == [0x5f087f5, 0x5f087ff, 0x5f08851, 0x5f08870]
print("node115", hashlib.sha256(proof["blob"]).hexdigest())
for a in sorted(seen):
    i = c[a]
    print(f"{a:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())


def outputs(code, data):
    def expect(a, mnemonic, operands):
        i = code[a]
        assert (i.mnemonic, i.op_str) == (mnemonic, operands)

    expect(0x5f08851, "call", "qword ptr [rax + 0x18]")
    expect(0x5f08854, "mov", "dword ptr [rsp], 0")
    expect(0x5f08863, "jns", "0x5f08a00")
    expect(0x5f08869, "mov", "rdx, rsp")
    expect(0x5f0886c, "lea", "rsi, [rdi + 5]")
    expect(0x5f08870, "call", "0x61bd4f0")
    expect(0x5f08875, "mov", "edx, dword ptr [rsp]")
    expect(0x5f08878, "mov", "qword ptr [rbp], rax")
    expect(0x5f0887c, "mov", "eax, edx")
    expect(0x5f0887e, "mov", "qword ptr [rbp + 8], rax")
    expect(0x5f08882, "mov", "eax, 0x100")
    expect(0x5f08887, "mov", "word ptr [rbp + 0x10], ax")
    expect(0x5f0888b, "mov", "eax, 1")
    assert data[0] >= 128
    consumed, length = proof["decode"](data)
    if length is None:
        length = code[0x5f08854].operands[1].imm
        consumed = None  # null, distinct from a valid buffer-relative offset
    return bool(code[0x5f0888b].operands[1].imm), (
        consumed, length, code[0x5f08882].operands[1].imm)


bad = bytes.fromhex("888080808000")
for addr in (0x5f08854, 0x5f08887, 0x5f0888b):
    i = c[addr]
    altered = bytearray(i.bytes)
    altered[-1 if addr == 0x5f08887 else -4] ^= 1
    changed, = proof["md"].disasm(altered, addr)
    try:
        outputs({**c, addr: changed}, bad)
    except AssertionError:
        print("rejected", hex(addr), altered.hex())
    else:
        raise AssertionError(hex(addr))

base = "a33e619260223998f60792fea7a1eae54d9ad70a7e7f9c87d44828411aaca5ba"
patch = "d72f81b975fe2f8e7026e19e5d826f81e97d4546c3ece89466a6253e52587886"
current = "851776cd801465e374f7a397f4f3aa42445e3bf4e7141965295d9904780f7edf"
for path in sys.argv[1:] or ["tools/memtable_iterator_step_fill_115.py"]:
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    assert digest in (base, patch, current)
    model = runpy.run_path(path)["StepFill"]
    print("model", digest)
    for data in (bad, bytes.fromhex("8080808000"), bytes.fromhex("8880808010")+bytes(8)):
        expected = outputs(c, data)
        entries = []

        def getter():
            entries.append(m.events.copy())
            return data

        m = model(inner_advance=lambda: None, inner_valid=lambda: True,
                  width=0, default_buffer=getter)
        try:
            result = m.run()
        except ValueError as exc:
            assert data == bad and expected == (True, (None, 0, 256))
            result = str(exc)
            assert "5-byte bound" in result
        else:
            assert data != bad and result == expected
        events = ["inner_advance", "inner_valid"]
        if digest in (patch, current):
            events.append("default_buffer")
        assert entries == [events] and m.events == events and not m.reported
        print(data.hex(), "static", expected, "model", result, "at entry", entries)
