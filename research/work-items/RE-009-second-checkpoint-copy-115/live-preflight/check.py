"""Join #115 mkdir and both copy branches to observed preflight locations."""
import re
import runpy
import struct
import subprocess
from pathlib import Path

d = runpy.run_path(str(Path(__file__).resolve().parent.parent / "restore-fatal-sites/check.py"))
image, rel = d["image"], d["rel"]


def edge(pc, opcode, expected, target=None):
    code = d["at"](image, pc, len(opcode) + 4)
    print(hex(pc), code.hex(), hex(expected), hex(target) if target else "direct")

    def valid(raw):
        return (raw.startswith(opcode)
                and pc + len(raw) + struct.unpack_from("<i", raw, len(opcode))[0] == expected)

    assert valid(code)
    if target:
        assert rel[expected] == target
    for i in range(len(code)):
        assert not valid(code[:i] + bytes([code[i] ^ 1]) + code[i+1:])


edge(0x44682cf, b"\xff\x15", 0x64e0940, 0x5c8f4c0)
edge(0x44682d5, bytes.fromhex("4885c00f85"), 0x446897c)
edge(0x4468984, b"\xe8", 0x1500b90)
edge(0x446899c, bytes.fromhex("4c8d05"), 0x648b868)
edge(0x44689ad, b"\xff\x15", 0x64df6a0, 0x1680c30)
for pc in (0x4468379, 0x4468700):
    edge(pc, b"\xff\x15", 0x64e0a18, 0x15028f0)
    edge(pc + 6, bytes.fromhex("4885c00f85"), 0x446887c)
edge(0x446888f, bytes.fromhex("4c8d05"), 0x648b8c0)
edge(0x44688a0, b"\xff\x15", 0x64df6a0, 0x1680c30)

for flags in ([], ["--release"]):
    cmd = d["cargo"] + flags + ["live_preflight", "--", "--nocapture"]
    print(*cmd)
    out = subprocess.check_output(cmd, text=True)
    print(out)
    got = re.findall(r"mode (\w+) preflight Some\(\((\d+), (\d+)\)\)", out)
    assert [(mode, int(line), int(col)) for mode, line, col in got] == [
        (mode, *d[key]) for mode in ("Zero", "Checkpoint") for key in ("home", "live")
    ]

# Verify actual cache linkage on each debug monomorphization of the split path.
# The earlier linkage trace above now belongs to the public reference adapter.
symbols = d["symbols"]
instances = [(x, size) for x, (name, size) in symbols.items() if name.endswith("::restore_using")]
assert instances
for pc, size in sorted(instances):
    lines = d["output"]("objdump", "-d", "-Mintel", "--start-address=" + hex(pc),
                        "--stop-address=" + hex(pc + size), d["exe"])
    seen = []
    for idx, line in enumerate(lines):
        if "rax,QWORD PTR [rip+" not in line or "#" not in line:
            continue
        slot = int(line.split("#")[1].split()[0], 16)
        dest = d["slots"].get(slot)
        name = symbols.get(dest, ("",))[0]
        if name.endswith(("::initialize_build_mode", "::checked_evm_source")):
            call = next(x for x in lines[idx + 1:] if "call " in x)
            assert call.endswith("call   rax")
            seen.append(name)
            print(hex(pc), line.split(" <")[0].strip(), hex(dest), name, call.strip())
    assert seen[:2] == [
        "node115_db::owned_db_home::directory::OwnedDbDir::initialize_build_mode",
        "node115_db::db_home::DbHome::checked_evm_source",
    ]
print("debug restore_using instances", len(instances))
