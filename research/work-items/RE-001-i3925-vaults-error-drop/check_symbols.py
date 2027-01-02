"""Check the captured Rust metadata difference and reject role or data drift."""
from hashlib import sha256
from pathlib import Path
import json
import sys
from verify import verify_records

original = Path(__file__).with_name("records.json").read_bytes()
if not (sha256(original).hexdigest() == "ad8c048f7d7c85c76be077988dc259bc4a0e38ba979438865e8e84702f64e8c7"):
    raise AssertionError()
pairs = [(b"1e1d673e3117a53b", b"1f2df1a6fe8fac16", 5),
         (b"c5edf4f61e730d9c", b"8ca622835bc14a28", 4),
         (b"a0bd50c703121350", b"c38f01e15430c4a7", 3)]
fresh = original
for a, b, count in pairs:
    if not (fresh.count(a) == count and b not in fresh):
        raise AssertionError()
    fresh = fresh.replace(a, b)
if not (sha256(fresh).hexdigest() == "10e6291afee9e35bfd1b7389d0c510294c0f03001569469ea6bcd34c70bf2614"):
    raise AssertionError()
if len(sys.argv) == 2:
    if not (Path(sys.argv[1]).read_bytes() == fresh):
        raise AssertionError()
for data in (original, fresh):
    verify_records(original, data)


def reject(raw):
    try:
        verify_records(original, raw)
    except AssertionError:
        return
    raise AssertionError("accepted drift")


def mutate(obj, key, value):
    old = obj[key]
    obj[key] = value
    reject((json.dumps(report, indent=2) + "\n").encode())
    obj[key] = old


reject(fresh.replace(pairs[0][1], pairs[1][1]))
reject(fresh.replace(pairs[1][1], pairs[1][0], 1))
reject(fresh.replace(b"drop_in_place", b"drop_as_slice"))
reject(fresh.replace(b"17h", b"17g"))
reject(fresh.replace(b"\n", b" \n", 1))
report = json.loads(fresh)
fields = labels = 0
for r in report["records"]:
    mutate(r, "start", r["start"] + 1)
    mutate(r, "body", r["body"] + "00")
    mutate(r, "cfi", r["cfi"] + "00")
    for f in r["relocations"]:
        mutate(f, "symbol", f["symbol"] + "+0x1")
        mutate(f, "addend", f["addend"] + 1)
        fields += 1
    for jump in r["tables"].values():
        for i, offset in enumerate(jump["table"]):
            mutate(jump["table"], i, offset + 1)
            labels += 1
if not ((fields, labels) == (25, 225)):
    raise AssertionError()
print("Rejected five hash/role/encoding controls, nine body/boundary/CFI changes,",
      "50 operand changes and 225 altered jump labels.")
