"""Static #115 trigger-view fixtures for a removed first-store value."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "RE-004-node115-spot-twap-view-units"))
import verify as v

image = v.x.load_image()
v.static_checks(image)
assert image.exact_fde(0x2d32af0) == (0x2d32af0, 0x2d32dde)
at = image.offset(0x2d32c5f)
call = image.blob[at:at+5]
assert call[0] == 232 and 0x2d32c64 + int.from_bytes(call[1:], "little", signed=True) == v.TRIGGER
m = v.machine_for(image)
for case in v.edge_cases():
    if case.kind or case.lk_tag != 2 or case.alloc_fail or case.npairs != 10:
        continue
    for side in (0, 1, 255):
        case.extra_b = side
        case.stamp = v.MAX - side
        case.flags = 0x010001
        (result, data), fix = v.interpret(m, case)
        raw = m.memory.bytes_at(v.STATE, 88)
        if result == "ok":
            fix.machine = m
            name = v.decode_out(data, fix, 0)["name"]
            data = name + " " + data[:120].hex()
        print(raw.hex(), case.base, case.quote, case.base_sz, case.quote_wei, data)
