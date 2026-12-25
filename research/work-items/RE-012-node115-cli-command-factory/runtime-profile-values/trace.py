"""Static callback loop and profile bindings, linked ELF VAs."""
import json
import sys
from pathlib import Path

parent = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(parent / "validator-reason"))
from check import fde, img, rel, span

fde(0x1630c90)
fde(0x164df60)
assert img.relative[rel(0x16343d1, b"\xff\x15")] == 0x164df60
span(0x16510cd, 0x16510f8)
span(0x1651144, 0x165115f)
call = span(0x1651585, 0x165159a)
assert call[:3].hex() == "ff5028"
assert rel(0x165159a, b"\x0f\x85") == 0x1652c1a
span(0x1652c1a, 0x1652c70)
assert span(0x1651604, 0x1651615)[:4].hex() == "4883c018"
assert rel(0x1651615, b"\x0f\x85") == 0x165117f
limit = span(0x1651a06, 0x1651a23)
assert limit[:5].hex() == "488378f802" and limit[16:23].hex() == "f685a001000002"
assert rel(0x1651a70, b"\xe8") == 0x1674f30
records = json.loads((parent / "records.json").read_text())
expected = {"commission-bps": 0x56544b0, "disable-delegations": 0x56547d0,
            "node-ip": 0x56546c0, "signer": 0x5654a90}
for item in records["validators"]:
    key = item["argument"]
    if item["command"] != "change-validator-profile" or key not in expected:
        continue
    target = expected.pop(key)
    fde(target)
    [binding] = item["bindings"]
    vt = int(binding["vtable"], 16)
    assert img.relative[vt + call[2]] == target != img.relative[vt + 24]
    print(key, hex(vt), "slot", call[2], hex(target), "wrong slot", hex(img.relative[vt + 24]))
    [arg] = [a for a in records["arguments"] if a["argument"] == key and a["command"] == item["command"]]
    va = int(arg["registration"], 16)
    assert img.relative[rel(va, b"\xff\x15")] == 0x1638840
    start = va - 600
    data = img.read(start, 600)
    pos = max(data.rfind(bytes.fromhex("c78424" + off)) for off in ("10020000","60040000","b0060000","000a0000"))
    assert pos >= 0
    flags = int.from_bytes(span(start + pos, start + pos + 11)[7:], "little")
    assert flags == 0x424 and not flags & limit[22] and (flags ^ 2) & limit[22]
assert not expected
