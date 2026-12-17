"""Run from the repository root with Python assertions enabled."""
import hashlib
import runpy
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")
base = Path(__file__).resolve().parent.parent
for name in ["tests/finished_flat.rs", "Cargo.toml"]:
    p = Path("src/bridge") / name
    print(hashlib.sha256(p.read_bytes()).hexdigest(), p)
ctx = runpy.run_path(str(base / "withdrawal-followups/replay.py"))
image, records, decoder = (ctx[k] for k in ("image", "records", "decoder"))
for slot, dest in [("64ead08", "455eba0"), ("64e6660", "43bc3d0")]:
    records("-Wr", f"000000000{slot}  0000000000000008 R_X86_64_RELATIVE                         {dest}")
for slot, name in [("64df508", "memcpy"), ("64df568", "memmove")]:
    records("-Wr", f"000000000{slot}  0000000" + ("700000006" if name == "memcpy" else "800000006") + " R_X86_64_GLOB_DAT")
ops = {}
for start, end, expected in [
    (0x4549930, 0x4549a35, "7dacf0e121a3c8bcfa52ab9161f46e87b7770158ca3c266427cddc6d80b71fc1"),
    (0x455eba0, 0x455ec44, "69d8d0a13c940b3b80e2468d75f5a1c363da998756051cce4ae075b77598beff"),
    (0x43bc3d0, 0x43bc434, "5133766e9e8113cc13546e7099928bd273636f3372759188db24f6df7306fa76"),
]:
    records("-wf", f"pc={start:016x}..{end:016x}")
    raw = image[start-4096:end-4096]
    assert hashlib.sha256(raw).hexdigest() == expected
    print(expected)
    for op in decoder.disasm(raw, start):
        ops[op.address] = op
        print(hex(op.address), op.bytes.hex(), op.mnemonic, op.op_str or "-")
    assert op.address + op.size == end


def check(code):
    for addr, slot in [(0x4549959, 0x64ead08), (0x455ebab, 0x64e6660),
                       (0x455ec12, 0x64df568), (0x455ec3e, 0x64df508)]:
        op = code[addr]
        assert op.address + op.size + op.disp == slot
    assert code[0x455ebd3].mnemonic == "setbe"
    assert code[0x43bc3e5].op_str == "r14d, 4"
    assert code[0x43bc3fc].op_str == "r9d, 0x30"


check(ops)
for addr, offset in [(0x4549959,-1), (0x455ebab,-1), (0x455ec12,-1), (0x455ec3e,-1),
                     (0x455ebd3,2), (0x43bc3e5,2), (0x43bc3fc,2)]:
    bad = bytearray(ops[addr].bytes)
    bad[offset] ^= 1
    try:
        check({**ops, addr: next(decoder.disasm(bad, addr))})
    except AssertionError:
        print("rejected", hex(addr), bad.hex())
    else:
        raise AssertionError(hex(addr))
