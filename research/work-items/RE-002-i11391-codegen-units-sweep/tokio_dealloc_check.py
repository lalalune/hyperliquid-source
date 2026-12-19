#!/usr/bin/env python3
"""Re-derive from #115 the three coexisting tokio 1.53.1 raw::dealloc cleanup shapes.

Lane i11389 (PR #12101, research/work-items/RE-002-i11389-tokio-dealloc-cgu4) rebuilt one
generic function, tokio::runtime::task::raw::dealloc, at several codegen-units values in
one harness: 1-2 units give a 68-byte out-of-line body, 4 units a 346-byte body that calls
<Box<dyn Any> as Drop>::drop at 0x15e7650 out of line, 5-32 units a 379-byte body that
inlines it. This script checks, from the pinned binary only, that #115 holds all three
shapes: each listed address starts a complete .eh_frame FDE of the stated length, and the
346/355-byte bodies contain a direct call to 0x15e7650 while the 379-byte bodies do not.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u  # noqa: E402

BOX_DROP = 0x15e7650
SHAPES = {
    68: [0x2b2ca40, 0x2b2cb30, 0x2b2cb80, 0x2b2cbd0, 0x2b2cc70, 0x2b2ccc0, 0x2b2cd10, 0x2b2cd60, 0x2b2cdb0,
         0x2b2ce50, 0x2b2cea0, 0x2b2cef0, 0x2b2cfe0, 0x2b2d030, 0x2b2d120, 0x2b2d1c0, 0x2b2d210, 0x2b2d260,
         0x2b2d2b0, 0x2b2d300, 0x2b2d350, 0x2b2d3a0, 0x2b2d530, 0x2b2d580, 0x2b2d5d0, 0x3d175d0, 0x5a977e0,
         0x5a97880, 0x5a97ab0, 0x5a97bf0],
    346: [0x15e3820, 0x15e3980, 0x15e3ae0, 0x15e3c40, 0x15e3da0, 0x15e41c0, 0x15e4320, 0x15e4be0, 0x15e4d40,
          0x15e5070, 0x15e51d0, 0x15e5330, 0x15e5490, 0x15e5750],
    355: [0x15e36b0, 0x15e46c0],
    379: [0x146c650, 0x146c7d0, 0x146e460, 0x146e5e0, 0x146e930, 0x146ec10, 0x14701c0, 0x1470430, 0x1470710,
          0x1470910, 0x1470a90, 0x1470c10, 0x1471da0, 0x1471f20, 0x1472230, 0x14723b0, 0x1473e70, 0x1473ff0,
          0x16a3db0, 0x16a3f30, 0x16a5770, 0x16a58f0, 0x16a7400, 0x16a7580, 0x16a7700, 0x16a7ba0, 0x16a8e40,
          0x16a8fc0, 0x16bddd0, 0x16bdf50, 0x16be260, 0x16be3e0, 0x16be560, 0x16be6e0, 0x16be9e0, 0x16becf0,
          0x16beff0, 0x16bf470],
}


def calls_to(img, start, size, dest):
    body = img.body(start, size)
    return sum(1 for k in range(len(body) - 4) if body[k] == 0xE8 and
               start + k + 5 + int.from_bytes(body[k + 1:k + 5], "little", signed=True) == dest)


def main():
    img = u.load_target()
    for size, starts in SHAPES.items():
        for s in starts:
            fde = img.fdes.get(s)
            assert fde and fde["end"] - s == size, f"{s:#x}: no complete {size}-byte FDE"
            n = calls_to(img, s, size, BOX_DROP)
            assert (n >= 1) == (size in (346, 355)), f"{s:#x}: {n} direct calls to {BOX_DROP:#x}"
    # Control: a body with the call removed must fail the 346-byte test.
    s = SHAPES[346][0]
    body = bytearray(img.body(s, 346))
    assert calls_to(img, s, 346, BOX_DROP) >= 1
    k = next(k for k in range(len(body) - 4) if body[k] == 0xE8 and
             s + k + 5 + int.from_bytes(body[k + 1:k + 5], "little", signed=True) == BOX_DROP)
    body[k] = 0x90
    assert not any(body[j] == 0xE8 and s + j + 5 + int.from_bytes(body[j + 1:j + 5], "little", signed=True) == BOX_DROP
                   for j in range(len(body) - 4))
    print("tokio raw::dealloc shapes in #115:", {k: len(v) for k, v in SHAPES.items()}, "OK")


if __name__ == "__main__":
    main()
