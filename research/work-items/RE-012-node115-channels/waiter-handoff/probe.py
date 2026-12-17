"""RE-012 #3911. Read the peer receive, replacement and one-word send paths."""
import hashlib
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

if not __debug__:
    sys.exit("Python -O disables validation")

node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3911 Linux x86-64 #115", digest)
print("Python", platform.python_version())


def run(*args):
    return subprocess.check_output(args, text=True, env={**os.environ, "LC_ALL": "C"})


for tool in ("readelf", "objdump"):
    print(run(tool, "--version").splitlines()[0])
relocs = run("readelf", "-rW", node)
for slot, target in (("64e0518", "5ce91b0"), ("64e4cb8", "5a8e7c0")):
    match = re.search(rf"^0+{slot} +0+8 R_X86_64_RELATIVE +{target}$", relocs, re.M)
    assert match, slot
    print(match[0])

# Half-open ELF VA slices, including both sides of the release CAS.
instructions = {}
for start, end in (
    (0x2AD01F5, 0x2AD01FA), (0x2AD421D, 0x2AD4222),
    (0x2CE0EA7, 0x2CE0EB2), (0x2CE0EC7, 0x2CE0ED2),
    (0x2CED799, 0x2CED805), (0x2CCF37B, 0x2CCF39B),
    (0x5CE91BE, 0x5CE9263), (0x2E07753, 0x2E07772),
    (0x2CEE119, 0x2CEE207),
):
    listing = run("objdump", "-d", "-Mintel", "-w", f"--start-address={start}",
                  f"--stop-address={end}", node)
    for line in listing.splitlines():
        if re.match(r"^\s+[0-9a-f]+:\t", line):
            print(line)
            address, raw, _ = line.strip().split("\t", 2)
            instructions[int(address[:-1], 16)] = bytes.fromhex(raw)


def verify(code):
    for pc, target in ((0x2AD01F5, 0x2CE0DE0), (0x2AD421D, 0x2CE0DE0),
                       (0x2CE0EAD, 0x2CED6B0), (0x2CE0ECD, 0x2CED6B0),
                       (0x2CED7AE, 0x2CCF230), (0x2CED7D3, 0x2CCF230),
                       (0x2E07761, 0x2CEE110)):
        assert code[pc] == b"\xe8" + (target - pc - 5).to_bytes(4, "little", signed=True), hex(pc)
    for pc, raw in {
        0x2CED7B9: "498dbf00010000", 0x2CED7C3: "ff154f2d7f03",
        0x2CED7DC: "7527", 0x2CED7FE: "f048ff4810",
        0x2CCF37F: "488b8110010000", 0x2CCF38E: "488b14d1",
        0x5CE91ED: "488903", 0x5CE91F0: "48895308",
        0x5CE91FB: "f0480fb15310", 0x5CE9201: "751d",
        0x5CE920B: "41ff542418", 0x5CE924E: "41ff542408", 0x5CE925B: "41ff5608",
        0x2CEE183: "48890cd0", 0x2CEE18C: "f04c09b810010000",
        0x2CEE1A7: "f0490fb18e10010000", 0x2CEE1BA: "754b",
        0x2CEE1BC: "498b8e00010000", 0x2CEE1D7: "49879610010000",
        0x2CEE1E3: "ff5108", 0x2CEE1FA: "ff15b86a7f03",
    }.items():
        assert code[pc] == bytes.fromhex(raw), hex(pc)


verify(instructions)
for pc, change in ((0x5CE9201, "741d"), (0x5CE920B, "41ff542408"),
                   (0x2CEE1E3, "ff5118"), (0x2CED7D3, "9090909090")):
    try:
        verify(instructions | {pc: bytes.fromhex(change)})
    except AssertionError as error:
        assert str(error) == hex(pc)
        print("Rejected", hex(pc), change)
    else:
        sys.exit(f"missed mutation at {pc:#x}")
