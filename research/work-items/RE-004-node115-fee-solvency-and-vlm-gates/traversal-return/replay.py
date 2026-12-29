"""Offline, from repository root after make fde-index."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
sha = hashlib.sha256(data).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #3913 Linux x86-64 #115", sha, sys.version.split()[0])
for tool in ("rustc", "cargo", "objdump"):
    print(subprocess.check_output([tool, "--version"], text=True).splitlines()[0])
index = Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()


def listing(start, end, spans):
    row, = (line for line in index if line.startswith(f"{start:#x}\t{end:#x}\t"))
    print(row)
    asm = subprocess.check_output(["objdump", "-d", "-Mintel", "-w",
        f"--start-address={start}", f"--stop-address={end}", node], text=True)
    for line in asm.splitlines():
        if line.startswith(" ") and any(a <= int(line.split(":")[0], 16) < b for a,b in spans):
            print(line.split(" <")[0].rstrip())


listing(0x36a1c20, 0x36a31ff, [(0x36a2e1c,0x36a2e29),(0x36a2eba,0x36a2ec7)])
listing(0x36a58d0, 0x36a5d40, [(0x36a58d0,0x36a599a),(0x36a5ad2,0x36a5aed),
    (0x36a5c18,0x36a5cf4)])
listing(0x457cbf0, 0x457ccac, [(0x457cbf0,0x457ccac)])


def check(code):
    # .text VA minus file offset = 0x1000. Follow both conditional edges.
    def branch(offset, prefix, dest):
        i = offset - 0x36a5cb2
        assert code[i:i+len(prefix)] == prefix
        assert offset + len(prefix) + 4 + struct.unpack_from("<i",code,i+len(prefix))[0] == dest
    branch(0x36a5cb2,b"\xe8",0x457cbf0)
    assert code[5:19] == bytes.fromhex("488b8c2498000000 b001 4883f902")
    branch(0x36a5cc5,b"\x0f\x84",0x36a5ae2)
    branch(0x36a5cd9,b"\x0f\x84",0x36a5ae0)
    branch(0x36a5cef,b"\xe9",0x36a5ae0)
    assert data[0x36a4ae0:0x36a4ae2] == b"\x31\xc0"


code = data[0x36a4cb2:0x36a4cf4]
check(code)
for va, replacement in [(0x36a5cc1,0x40),(0x36a5cc4,1),(0x36a5cc7,0x15),(0x36a5cf0,0xee)]:
    changed = bytearray(code)
    changed[va-0x36a5cb2] = replacement
    try:
        check(changed)
    except AssertionError:
        print(hex(va), "mutation rejected", hex(replacement))
    else:
        raise AssertionError("mutation escaped")
