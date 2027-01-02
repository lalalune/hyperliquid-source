"""Static mode-4 results, including the four stores before a bounds panic."""
from collections import Counter
from pathlib import Path
import runpy
import vault_base_conversion115 as b

here = Path(__file__).resolve().parent
a = runpy.run_path(str(here.parent/"address-probes/replay.py"))
base, image = a["base"], a["image"]
for slot, target in [(b.SLOT_LOOP, b.LOOP), (b.SLOT_CALLEE, b.CALLEE)]:
    print(hex(slot), base["rel"][slot])
    if not (base["rel"][slot][:2] == (8, target)):
        raise AssertionError()
base["window"](*image.exact_fde(0x446bdd0), 0x446bdd0, 0x446be3f)
for start in [b.LOOP, b.RANGE, b.CALLEE]:
    base["window"](*image.exact_fde(start), *image.exact_fde(start))
print(hex(b.JUMP_TABLE), base["image"].get(b.JUMP_TABLE, 20).hex(), b.jump_rows(image))


class Trace(b.Harness):
    def on_bounds(self, machine):
        self.index = machine.regs[b.RDI]
        if not (machine.regs[b.RSI] == len(self.case.rows)):
            raise AssertionError()
        super().on_bounds(machine)


h = Trace(image)
inputs, expected, counts = [], [], Counter()
hi, lo = b.INT_MAX, b.INT_MIN
for i in range(256):
    values = [1, 2, [0, hi, 1 << 63, 1 << 32, 97, hi//2, 2**32-1, 333][i % 8]]
    start = [hi, lo, 0, 9][i//8 % 4]
    row = b.row_value([0, 0, 256, 1][i//8 % 4], [1, 333, 0, 2**32-1][i//16 % 4],
                      [hi, lo, -19, 31][i//2 % 4], [1, -1, 2, lo][i//64])
    sets = [
        [(10002, row)],
        [(1, b.row_value(1, 2, hi, 5)), (10002, row), (b.U64, row)],
        [(j*10000, b.row_value(0, 3, hi if j % 3 else lo, hi if j % 4 else lo))
         for j in range(13)] + [(130002, row)],
    ]
    for items in sets:
        for tree in (0, 1):
            c = b.Case("rows", "tree" if tree else "deque", items, values, start=start,
                       cap=len(items)+1, head=len(items), height=int(len(items)>11),
                       chunks=[2], mode=4, flag=0, capb=i, junk=0x55)
            try:
                out, log = h.run(c)
                if out[0] == "panic":
                    out = ("bounds", h.index, *out[2:]) if out[1] == "bounds" else ("unwrap",)
            except b.Halt as exc:
                if not (str(exc) in ("division by zero at 0x448b85a", "division by zero at 0x448b884")):
                    raise AssertionError(exc)
                out, log = ("division",), h.log
            events = "-"+"".join({b.LOC_SIGNED:"S", b.LOC_UNSIGNED:"U", b.LOC_CALLEE:"R"}[loc]
                                  for kind, loc in log if kind == "overflow")
            fields = [tree, i, start, len(values), *values]
            for key, data in items:
                fields += [key, *data[:4]]
            inputs.append(" ".join(str(x & b.U64) for x in fields)+"\n")
            expected.append(" ".join(map(str, (*out, events))))
            group = (tree, len(items), out[0])
            if not counts[group]:
                print(i, group, values, start, row, expected[-1])
            counts[group] += 1
print(sorted(counts.items()))
for level in (0, 3):
    a["build"](here/"probe.rs", inputs, expected, level)
for mutation in [("row[0] as u32 != 0", "row[0] as u8 != 0"),
                 ("divisor.min(u64::from(cap))", "divisor"),
                 ("source_cap.is_some()", "false"),
                 ("sums.magnitude.checked_add(magnitude)", "sums.magnitude.checked_add(quotient)")]:
    a["build"](here/"probe.rs", inputs, expected, 3, mutation)
