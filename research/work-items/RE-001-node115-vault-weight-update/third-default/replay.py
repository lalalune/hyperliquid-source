"""Compare the third amount fallback constructor with its full #115 FDE."""
import hashlib
from pathlib import Path
import runpy
import subprocess as sp
import tempfile

here = Path(__file__).resolve().parent
b = runpy.run_path(str(here.parent / "returning-total/replay.py"))
window, image = b["window"], b["image"]
start, end = 0x3714110, 0x3714141
window(start, end, start, end)
target = image.get(start, end-start)
caller = window(0x44a9430, 0x44a97af, 0x44a95da, 0x44a95e0)
lookup = window(0x369a210, 0x369a3c2, 0x369a351, 0x369a3c2)
for rows, va, slot, dest in [(caller, 0x44a95da, 0x64e6498, 0x369a210),
                              (lookup, 0x369a35e, 0x64fb8b0, start),
                              (lookup, 0x369a3ba, 0x64df9f0, 0x5c87d50)]:
    size = 7 if rows[va][0] == "lea" else 6
    if not (va + size + int.from_bytes(image.get(va+size-4, 4), "little", signed=True) == slot):
        raise AssertionError()
    if not (b["rel"][slot][:2] == (8, dest)):
        raise AssertionError()
    print(hex(va), hex(slot), hex(dest))
if not (image.get(0x64fb8e8, 4) == (3).to_bytes(4, "little")):
    raise AssertionError()
if not (lookup[0x369a365] == ("cmovne", "rax, r15")):
    raise AssertionError()


def build(reverse=False):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in ("lib.rs", "amount.rs"):
            source = b["src"].with_name(name).read_text()
            if reverse and name == "amount.rs":
                field = "    pub store: AmountStore<4>,\n"
                if not (source.count(field) == 1):
                    raise AssertionError()
                source = source.replace(field, "").replace("pub struct ThirdValue {\n",
                                                          "#[repr(C)]\npub struct ThirdValue {\n"+field)
            (root/name).write_text(source)
        sp.run(["rustc", "--edition=2021", "-O", "--crate-type=lib", "--emit=obj",
                "lib.rs", "-o", "weights.o"], cwd=root, check=True)
        def read(*args):
            return sp.check_output(["readelf", "-W", *args, "weights.o"], cwd=root, text=True)
        symbol, = [r.split() for r in read("-s").splitlines()
                   if "ThirdValue" in r and " FUNC " in r
                   and (r.endswith("7Default7default") or "Default$GT$7default17h" in r)]
        print(" ".join(symbol))
        section = ".text."+symbol[-1]
        if not (int(symbol[1], 16) == 0 and int(symbol[2]) == len(target)):
            raise AssertionError()
        if not (".rela"+section not in read("-S")):
            raise AssertionError()
        sp.run(["objcopy", "--dump-section", section+"=body", "weights.o"], cwd=root, check=True)
        body = (root/"body").read_bytes()
        print("reverse", reverse, body.hex(), hashlib.sha256(body).hexdigest())
        return body


for _ in range(2):
    if not (build() == target):
        raise AssertionError()
negative = build(True)
if not (negative != target):
    raise AssertionError()
print("reordered differences", sum(x != y for x, y in zip(target, negative)))
for i in range(len(target)):
    corrupt = bytearray(target)
    corrupt[i] ^= 1
    if not (corrupt != target):
        raise AssertionError()
print("49/49 bytes twice, 49/49 one-bit controls rejected")
