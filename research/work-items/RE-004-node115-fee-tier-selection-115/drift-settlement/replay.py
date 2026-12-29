"""Drive the existing #115 ledger interpreter across the large-sort call."""
import contextlib
import io
import runpy
from pathlib import Path

root = Path(__file__).resolve().parent.parent
prior = root / "group-settlement"
with contextlib.redirect_stdout(io.StringIO()) as transcript:
    model = runpy.run_path(str(prior / "replay.py"))
assert transcript.getvalue() == (prior / "cases.txt").read_text(encoding="utf-8")
replay, image, s = (model[k] for k in ("replay", "img", "s"))
print("#", s.SHA)
for slot in [0x64e8140, 0x64eb378]:
    print("# slot", hex(slot), hex(image.relative()[slot]))
for va in [0x4dbfd70, 0x4f42680, 0x4f96670, 0x54c7b10]:
    a, b = image.exact_fde(va)
    print("# FDE", hex(a), hex(b))
for a, b in [(0x54c7e71, 0x54c7e81), (0x4dbfe31, 0x4dbfe5b),
             (0x54c8280, 0x54c82a0), (0x54c8590, 0x54c85e8)]:
    print("#", hex(a), image.blob[image.offset(a):image.offset(b)].hex())


def fixture(n):
    return [((i*7 + i//5) % 9, [((i//3) % 3, (i*5 + i//7) % 3)]) for i in range(n)]


for n in [20, 21, 22, 31, 32, 33, 63, 64, 65, 78]:
    groups = fixture(n)
    spec = "/".join(f"{owner}{tag}:{user}" for owner, [(tag, user)] in groups)
    for balances, initial in [([7, 11, 13], 17), ([s.U64, 1, 0], 1), ([7, 11, 13], s.U64)]:
        print(spec, *balances, initial, replay(groups, balances, initial))

for n, va, value in [(21, 0x5b2e1bd, 0x75), (65, 0x54c8286, 0)]:
    args = fixture(n), [7, 11, 13], 17
    changed = replay(*args, {va: value})
    assert changed != replay(*args)
    print("# mutation", n, hex(va), value, changed)
