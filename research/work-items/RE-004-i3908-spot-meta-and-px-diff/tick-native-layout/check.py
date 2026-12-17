"""Run only independently compiled Rust, checking the linked functions first."""
from collections import Counter
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path[:0] = [str(here.parent/"tick-caller"), str(here.parent/"fixed-tick-index")]
import compare as elf
import replay as lookup


def linked(exe, obj):
    image = exe.read_bytes()
    table = sp.check_output(["nm", "-S", exe], text=True).splitlines()

    def symbol(suffix):
        row, = [line.split() for line in table if suffix in line]
        return int(row[0], 16), int(row[1], 16), row[3]

    def load(addr, size):
        s, = [s for s in elf.sections(image) if s["flags"] & 2 and s["type"] != 8
              and s["address"] <= addr and addr+size <= s["address"]+s["size"]]
        off = addr-s["address"]+s["offset"]
        return image[off:off+size]

    for name, (va, destinations) in elf.plans.items():
        elf.check(obj, name, va, destinations)
        addr, size, sym = symbol(" T tick" if name == "tick" else "code5probe17h")
        raw = elf.section(obj.read_bytes(), ".text."+sym)
        body = load(addr, size)
        print("linked", sym, hex(addr), size, body.hex())
        normalized = bytearray(body)
        rels = elf.section(obj.read_bytes(), ".rela.text."+sym)
        for (i, info, add), dest in zip(struct.iter_unpack("<QQq", rels), destinations, strict=True):
            assert add == -4
            placed = addr+i+4+struct.unpack_from("<i", body, i)[0]
            if info & 0xffffffff == 4:
                callee = "code5probe17h" if dest == 0x3ed2180 else "code6digest17h"
                assert placed == symbol(callee)[0]
                print("direct", hex(addr+i-1), hex(placed), callee)
            normalized[i:i+4] = bytes(4)
        assert normalized == raw


def streams():
    for triple, h, rows, slots, ctrl in lookup.cases():
        n = len(slots)
        if n and (n & (n-1) or len(ctrl) < n+15 or 255 not in ctrl[:n]):
            continue
        yield triple, h, rows, slots, ctrl
    # Every lane, with empty markers BEFORE the match, a second matching
    # fingerprint, and a bad row on either side of an actual hit.
    im = lookup.native.Image()
    try:
        for triple in lookup.native.stimuli()[::53]:
            h, _ = lookup.native.evaluate(im, triple)
            k = triple[2]
            for lane in range(16):
                for other in [0, 2]:
                    slots = [0]*32
                    ctrl = [255]*32
                    for delta, row in [(15-lane, other), (lane, 1)]:
                        i = (h+delta) % 32
                        ctrl[i] = h >> 57
                        slots[i] = row
                    yield triple, h, [k^1,k], slots, ctrl+ctrl[:16]
    finally:
        im.close()


def run(exe):
    inputs, expected = [], []
    for triple, h, rows, slots, ctrl in streams():
        payload = " ".join(map(str, [*triple,len(rows),*rows,len(slots),*slots,*ctrl]))
        outcome = lookup.oracle(h, triple[2], rows, slots, ctrl)
        assert outcome != "invalid"
        value = "panic 37:28" if outcome.startswith("bounds ") else str(1000*int(outcome))
        for pair, answer in [(1,value), (2,"panic 55:24"), (2**64-1,"panic 55:24")]:
            inputs.append(f"{pair} {payload}")
            expected.append(answer)
    data = ("\n".join(inputs)+"\n").encode()
    result = sp.check_output([exe], input=data, timeout=20)
    assert result.decode().splitlines() == expected
    print("input/output", elf.sha(data), elf.sha(result))
    print("matched", len(expected), dict(Counter(expected)))


with tempfile.TemporaryDirectory(dir="work") as td:
    obj, exe = Path(td)/"run.o", Path(td)/"run"
    args = ["rustc", "--edition=2024", "-O", "-C", "overflow-checks=yes",
            "-C", "codegen-units=1", str(here.relative_to(Path.cwd())/"run.rs")]
    print(*args, "--emit=obj,link")
    def build():
        sp.run([*args, f"--emit=obj={obj},link={exe}"], check=True)
        return elf.sha(obj.read_bytes()), elf.sha(exe.read_bytes())
    first = build()
    assert first == build()
    print("identical builds", *first)
    linked(exe, obj)
    run(exe)
