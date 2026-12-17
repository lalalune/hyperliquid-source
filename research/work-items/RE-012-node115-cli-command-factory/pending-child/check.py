"""Read the linked #115 command declarations and test the reconstructed caller."""
from pathlib import Path
import runpy
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent
shared = runpy.run_path(str(here.parent / "child-switches/check.py"))
img, span, rel, fde, args = (shared[k] for k in ("img", "span", "rel", "fde", "args"))


def indirect(pc, expected):
    slot = rel(pc, b"\xff\x15")
    print(hex(slot), "->", hex(img.relative[slot]))
    assert img.relative[slot] == expected


for va in (0x564e1a0, 0x1638840, 0x1630c90, 0x163a070, 0x162c890,
           0x16382c0, 0x164df60, 0x16725e0):
    fde(va)
assert rel(0x1633e56, b"\xe8") == 0x1630c90
indirect(0x1631c90, 0x163a070)
indirect(0x16311e3, 0x162c890)
indirect(0x16343d1, 0x164df60)
indirect(0x1631f8d, 0x1635940)
indirect(0x1631e19, 0x16382c0)
assert rel(0x1631e31, b"\x0f\x85") == 0x1634435
assert rel(0x163207a, b"\xe9") == 0x16344a0
assert rel(0x1631290, b"\x0f\x84") == 0x16316a0
assert rel(0x1650cc8, b"\xe8") == 0x16725e0
span(0x1650c72, 0x1650cc8)
span(0x43cc1b, 0x43cc1b+61)
special = span(0x16382c0, 0x163835a)
assert b"help" in special and b"vers" in special and b"sion" in special
value_bit = span(0x1638d2d, 0x1638d35)[1]
empty = span(0x163a10e, 0x163a111)[2]
equals = int.from_bytes(span(0x163a366, 0x163a382)[2:6], "little")
allow = span(0x162cdfe, 0x162ce07)[-1] << 8
prefix = span(0x162ce1d, 0x162ce57)[4:6].decode()
assert (value_bit, empty, equals, allow, prefix) == (32, 4, 8192, 4096, "--")


def pending(bits):
    return bits & (value_bit | empty | equals | allow) == value_bit | empty


def sample(key):
    return {"validator": "01"*20, "wei": "9", "node-ip": "127.0.0.1",
            "signer": "02"*20, "commission-bps": "4", "disable-delegations": "false",
            "replica-cmds-style": "actions"}.get(key, "text")


rows = []
for a in args:
    cmd, key = a["command"], a["argument"]
    pc = int(a["registration"], 16)
    indirect(pc, 0x1638840)
    ptr = int(a["namePointer"], 16)
    assert span(ptr, ptr+len(key)).decode() == key
    if a["rawFlags"] == "0x404":
        continue
    start = pc - (142 if a["requiredNameAppendBit"] else 210)
    ins = span(start, start+11)
    assert ins[:3] == b"\xc7\x84\x24"
    bits = int.from_bytes(ins[7:], "little")
    assert bits == int(a["rawFlags"], 16) and pending(bits)
    assert all(not pending(bits ^ mask) for mask in (value_bit, empty, equals, allow))
    rows.append((cmd, key))
assert len(rows) == 20
for pc, key in [(0x5657ef3, "write-user-clearinghouse-states"), (0x5659362, "replica-cmds-style")]:
    assert pending(int.from_bytes(span(pc, pc+11)[-4:], "little"))
    rows.extend((cmd, key) for cmd in ("run-validator", "run-non-validator"))


def compare(cases, directory):
    lib = Path(sys.argv[1]) / "debug"
    with tempfile.TemporaryDirectory() as temp:
        exe = Path(temp) / "probe"
        sp.run(["rustc", "--edition=2024", directory / "probe.rs", "-L", lib / "deps",
                "--extern", f"hl_node={lib}/libhl_node.rlib", "-o", exe], check=True)
        output = sp.check_output([exe], input="".join(s+"\n" for s in cases), text=True)
    misses = 0
    for (line, expected), got in zip(cases.items(), output.splitlines(), strict=True):
        print(line, "expected", repr(expected), "got", repr(got))
        misses += expected != got
    print(len(cases), "cases", misses, "mismatches")
    assert not misses


if __name__ == "__main__":
    cases = {}
    for cmd, key in rows:
        peers = [a for a in args if a["command"] == cmd and a["argument"] != key]
        required = ["--"+a["argument"]+"="+sample(a["argument"]) for a in peers if a["requiredNameAppendBit"]]
        base = " ".join([key, "--chain=Testnet", cmd] + required + [prefix+key])
        cases[base] = "missing "+key
        cases[base+" "+sample(key)] = "value "+sample(key)
        for action in ("help", "version"):
            cases[base+" "+prefix+action] = action+" "+cmd
        cases[base+" --unknown-child"] = "unknown --unknown-child"
        if sample(key) == "text":
            cases[base+"=--help"] = "value --help"
        for a in peers:
            if a["rawFlags"] == "0x404":
                cases[base+" --"+a["argument"]] = "missing "+key
        if cmd.startswith("run-"):
            cases[base+" --write-trades"] = "missing "+key
    compare(cases, here)
