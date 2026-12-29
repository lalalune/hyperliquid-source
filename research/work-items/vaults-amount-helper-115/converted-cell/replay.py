"""Join two digest-checked static evaluators at the base conversion call."""
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, "tools")
import vault_amount_helper115 as outer
import vault_base_conversion115 as inner

print("RE-010 #115", outer.SHA256)
converter = inner.Harness(inner.load_image())


class Joined(outer.Harness):
    def on_base(self, machine):
        # Reuse checks on the caller's actual pointer, flags, context and array.
        super().on_base(machine)
        regs = machine.regs
        selected = regs[outer.RSI] != outer.DEFAULT1
        assert selected == (self.case.cell is not None)
        start, items = self.primary if selected else self.default
        call = inner.Case("rows", "deque", items, [3, 5], start=start,
                          flag=regs[outer.RDX], mode=regs[outer.RCX],
                          capb=regs[outer.R8] & 255, cap=4, head=3)
        raw, events = converter.run(call)
        assert raw[0] == "ok"
        self.words = inner.signed_view(raw)[1:]
        self.counts = (sum(loc != inner.LOC_UNSIGNED for _, loc in events),
                       sum(loc == inner.LOC_UNSIGNED for _, loc in events))
        for index, word in enumerate(raw[1:]):
            machine.memory.write(regs[outer.RDI] + 8 * index, 8, word)


def rust_cell(cell):
    start, items = cell
    rows = ",".join(
        f"({key}, ConversionRow{{tag:{tag}, divisor:{div}, offset:{off}, multiplier:{mul}, precision:0}})"
        for key, (tag, div, off, mul, _) in items)
    return f"ConversionCell{{start:{start}, items:&[{rows}]}}"


image = outer.load_image()
h = Joined(image)
max_i = (1 << 63) - 1
max_u = (1 << 64) - 1
groups = [
    [],
    [(10001, inner.row_value(1, 3, 13, -2))],
    [(0, inner.row_value(257, 2, 71, -3))],
    [(0, inner.row_value(0, 1, 0, 3)), (1, inner.row_value(1, 2, -4, -1))],
    [(0, inner.row_value(1, 1, max_i, 1))],
    [(i * 10000, inner.row_value(0, 1, 0, max_i // 3)) for i in range(3)],
]
cases = []
for present, start, items, held, extra in itertools.product(
        (True, False), (0, max_i - 1, -max_i - 1), groups,
        (0, 99, max_u), (None, (1, 101), (2, 101))):
    selected = (start, items)
    other = (17, [(1, inner.row_value(0, 2, 0, 4))])
    h.primary, h.default = (selected, other) if present else (other, selected)
    store = outer.Store("deque", [(0, held)], 1, 0)
    third = outer.Store("deque", [(int(extra is None), 1)], 1, 0)
    case = outer.Case("join", bytes(range(20)), 7 if present else None, 11,
                      0, store, store, 0, third, 0, *(extra or (0, 0)))
    outcome, events = h.run(case)
    assert outcome[0] == "ret"
    value = outer.signed(outcome[1])
    errors = ",".join({outer.LOC_SUM: "AmountOverflow::Sum",
                       outer.LOC_TOTAL: "AmountOverflow::Total"}[event[1]]
                      for event in events if event[0] == "overflow")
    primary = f"Some({rust_cell(h.primary)})" if present else "None"
    bonus = f"Some({extra})" if extra else "None"
    cases.append(f"check({primary},{rust_cell(h.default)},{held},{bonus},{value},&[{errors}],{h.words + h.counts});")

code = """
use vaults::amount::*;
fn check(cell:Option<ConversionCell>, default:ConversionCell, held:u64, extra:Option<(u8,u64)>,
         value:i64, errors:&[AmountOverflow], expected:(i64,u64,u64,i64,usize,usize)) {
    let (result,a) = vault_amount_from_rows(cell,default,&[3,5],held,extra).unwrap();
    assert_eq!(result.value,value);
    assert_eq!(result.overflows,errors);
    assert_eq!((a.signed_total,a.unsigned_second,a.unsigned_magnitude,a.signed_offset_total,
                a.signed_overflows,a.unsigned_overflows),expected);
}
fn main() {
""" + "\n".join(cases) + "\n}"
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / "check.rs").write_text(code, encoding="utf-8")
    build = subprocess.run(["rustc", "--edition=2021", str(path / "check.rs"), "-o", str(path / "check"), "-L", "dependency=" + str(Path("work/vault/debug/deps").resolve()),
                            "--extern", "vaults=" + str(Path("work/vault/debug/libvaults.rlib").resolve())],
                           capture_output=True, text=True)
    if build.returncode:
        print(sorted(set(line for line in build.stderr.splitlines() if line.startswith("error[")))[:5])
        sys.exit(1)
    subprocess.run([path / "check"], check=True)
    print("joined cases", len(cases), "mismatches 0")

# Last fixture saturates the second accumulator to UINT_MAX.
wrong = Joined(image, {0x44a94a7: 0x28})
wrong.primary, wrong.default = h.primary, h.default
changed, _ = wrong.run(case)
assert changed[0] == "ret" and changed != outcome
print("read rsp+0x28 instead of rsp+0x20", value, "->", outer.signed(changed[1]))
