"""Follow the ordered end-of-map guards and derive the chain store."""
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "json-quoted-value"))
from replay import frames, image, md


def caller(start):
    f = frames[start]
    raw = image.read(start, f["end"] - start)
    print("FDE", hex(f["fde"]), hex(start), hex(f["end"]), hashlib.sha256(raw).hexdigest())
    ops = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ops.values()) == len(raw)
    return ops


def path(ops, pc, stop):
    trace = []
    for _ in range(40):
        i = ops[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
        trace.append(i)
        if i.mnemonic == stop:
            return trace
        assert not i.mnemonic.startswith("j")
        pc += i.size
    raise AssertionError(hex(pc))


def rip(i):
    return i.address+i.size+i.disp


def compare():
    old = json.loads((root/"locus-field-visitor/results.json").read_text(encoding="utf-8"))
    new = json.loads(Path("work/locus-results.json").read_text(encoding="utf-8"))
    for a, b in zip(old, new, strict=True):
        assert b["raw_equal"] and a["compiler_hex"] == b["compiler_hex"]
        print("visitor replay", b["va"], b["size"], b["compiler_sha256"])
    rows = bytearray()
    for start, entry, store, copy, write, fmt in [
        (0x1f7e100, 0x1f7e2db, 0x1f816ea, 0x1f7fd8b, 0x1f7ef82, 0x2e31fb0),
        (0x4112920, 0x4112afb, 0x4115efa, 0x411450b, 0x411377f, 0x46f32c0),
    ]:
        ops = caller(start)
        pc = path(ops, entry, "jne")[-1].operands[0].imm
        errors = []
        for n in range(7):
            guard = path(ops, pc, "jne")
            [test] = [i for i in guard if i.mnemonic == "cmp"]
            if n == 5:
                assert test.disp == ops[write].disp and ops[write].mnemonic == "mov"
                print("reader write", hex(write), ops[write].bytes.hex(), ops[write].op_str)
                empty = test.operands[1].imm
            pc = guard[-1].operands[0].imm
            fail = path(ops, guard[-1].address+guard[-1].size, "call")
            assert fail[-1].operands[0].imm == fmt
            label = image.read(rip(fail[0]), fail[2].operands[1].imm)
            [template] = [rip(i) for i in fail if i.mnemonic == "lea" and i.op_str.startswith("rdi, [rip")]
            raw = image.read(template, 20)
            assert raw[16:] == b"\xc0\x01`\0" and raw[0] == 15 and len(label) == 3
            print("format", hex(template), raw.hex(), hex(rip(fail[0])), label.hex())
            errors.append(raw[1:16]+label+raw[18:19])
        load, put, _, _, branch = path(ops, store, "je")
        jump = ops[branch.address+branch.size]
        assert jump.mnemonic == "jmp" and jump.operands[0].imm == copy
        _, base, length, call = path(ops, copy, "call")
        assert load.disp == ops[write].disp and put.op_str.endswith(", al")
        offset = put.disp-base.disp
        assert length.operands[1].imm == 0xba0 and empty == 4
        for flags in range(64):
            for tag in range(empty+1):
                present = [flags >> i & 1 for i in range(6)]
                present.insert(5, tag != empty)
                msg = next((e for p, e in zip(present, errors) if not p), bytes(19))
                rows.extend(struct.pack("<BB19sHB", flags, tag, msg, offset, tag))
    probe = ["work/map-prefix"]
    subprocess.run(probe, input=rows, check=True)
    print("matched", len(rows)//24, hashlib.sha256(rows).hexdigest())
    for index in [2, 315*24+21, 315*24+23]:
        bad = rows.copy()
        bad[index] ^= 1
        r = subprocess.run(probe, input=bad, capture_output=True)
        assert r.returncode and b"assertion" in r.stderr
        print("rejected", index)


if __name__ == "__main__":
    compare()
