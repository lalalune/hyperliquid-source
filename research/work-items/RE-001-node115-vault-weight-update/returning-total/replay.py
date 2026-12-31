"""Run at repository root. Only independently authored Rust is executed."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile

import capstone

assert __debug__
here = Path(__file__).resolve().parent
items = here.parents[1]
src = Path("src/node115-vault-weight-update/lib.rs")
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #3925 node #115", digest, "capstone", capstone.__version__, flush=True)
helper = runpy.run_path(str(items / "RE-001-node115-registry-row-labels/verify.py"))
image = helper["Image"](data)
rel = image.relocs()
_, fdes = helper["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def window(start, end, lo, hi):
    assert any(f["start"] == start and f["end"] == end for f in fdes)
    print("FDE", hex(start), hex(end), flush=True)
    rows = [r for r in decoder.disasm(image.get(start, end-start), start) if lo <= r.address < hi]
    assert rows[0].address == lo and rows[-1].address + rows[-1].size == hi
    for r in rows:
        print(hex(r.address), r.bytes.hex(), r.mnemonic, r.op_str, flush=True)
    return {r.address: (r.mnemonic, r.op_str) for r in rows}


def location(slot, addr, path, line):
    assert rel[slot][:2] == (8, addr)
    raw = image.get(slot, 24)
    assert int.from_bytes(raw[8:16], "little") == len(path)
    assert int.from_bytes(raw[16:20], "little") == line
    assert image.get(addr, len(path)) == path
    print(hex(slot), raw.hex(), rel[slot], hex(addr), path, line, flush=True)


if __name__ == "__main__":
    assert window(0x44ae810, 0x44af2e1, 0x44aee4c, 0x44aee51)[0x44aee4c] == ("call", "0x44ad9e0")
    window(0x44ad9e0, 0x44ae31f, 0x44ad9e0, 0x44ada2f)
    cold = window(0x44ad9e0, 0x44ae31f, 0x44ae2a5, 0x44ae2d4)
    assert cold[0x44ae2b9] == ("cmovno", "rbx, rax")
    assert cold[0x44ae2cf] == ("jmp", "0x44ada18")
    assert rel[0x64e4ea8][:2] == (8, 0x4524e40)
    print("0x64e4ea8", rel[0x64e4ea8], flush=True)
    window(0x4524e40, 0x4524fb1, 0x4524e40, 0x4524ea7)
    location(0x648ba50, 0x43df4b, b"l1/src/qtys/impl_ntl.rs", 70)

    oracle = runpy.run_path(str(items / "RE-001-node115-vault-redistribution/rational-reference.py"))
    ref = oracle["reference"]
    inputs, expected = [], []
    overflows = wrapping = 0
    for a, b, w, selected in oracle["inputs"]():
        inputs.append(f"{a} {b} {w} {int(not selected)}\n")
        overflow = not -(1 << 63) <= a+b < 1 << 63
        overflows += overflow
        existing = ref(a, b, w, selected)
        target = existing if selected else ref(a, b, 0, True)
        expected.append(f"{int(overflow)} {existing} {target}")
        if overflow and existing != ref(a, b, w, selected, "wrapping-total"):
            wrapping += 1
    assert wrapping > 0
    print("cases", len(inputs), "overflow", overflows, "wrapping differences", wrapping, flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        lib = tmp + "/libweights.rlib"
        exe = tmp + "/check"
        for level in ("0", "3"):
            flags = ["rustc", "--edition=2021", "-C", "opt-level="+level]
            subprocess.run(flags + ["--crate-type=rlib", "--crate-name=weights", src, "-o", lib], check=True)
            subprocess.run(flags + [here/"check.rs", "--extern", "weights="+lib, "-o", exe], check=True)
            result = subprocess.check_output([exe], input="".join(inputs), text=True)
            assert result.splitlines() == expected
            print(level, "all equal", hashlib.sha256(result.encode()).hexdigest(), flush=True)
