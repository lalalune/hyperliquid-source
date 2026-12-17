"""Static RE-008 #115 vote batch evidence. Run from the repository root."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
import re
import sys
import capstone

binary = Path("artifacts/node/115/hl-node")
data = binary.read_bytes()
digest = sha256(data).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError("wrong capture")
print("RE-008 Linux x86-64 node #115", digest)
print(sys.version.split()[0], "capstone", capstone.__version__)
print(check_output(["readelf", "-v"], text=True).splitlines()[0])
headers = check_output(["readelf", "-SW", binary], text=True)
va, offset = (int(x, 16) for x in re.search(r"\.text +PROGBITS +(\w+) +(\w+)", headers).groups())
frames = check_output(["readelf", "-wf", binary], text=True)
relocs = check_output(["readelf", "-Wr", binary], text=True)
print(next(x for x in relocs.splitlines() if x.startswith("00000000064dfb50 ") and "memcmp@" in x))
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def record(extents, ranges, edges, mutations):
    rows = {}
    for start, end in extents:
        print(next(x for x in frames.splitlines() if f"FDE cie=" in x and
                   f"pc={start:016x}..{end:016x}" in x))
        body = data[start-va+offset:end-va+offset]
        print("body", sha256(body).hexdigest())
        rows.update({i.address: i for i in decoder.disasm(body, start)})
    for lo, hi in ranges:
        pos = lo
        while pos < hi:
            i = rows[pos]
            print(f"{pos:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}".rstrip())
            pos += i.size
        assert pos == hi

    def validate(table):
        for addr, expected in edges.items():
            i = table[addr]
            if (i.mnemonic, i.op_str) != expected:
                raise ValueError(hex(addr))
    validate(rows)
    for addr, index in mutations:
        raw = bytearray(rows[addr].bytes)
        raw[index] ^= 1
        changed = next(decoder.disasm(bytes(raw), addr))
        try:
            validate({**rows, addr: changed})
        except ValueError:
            print("detected", hex(addr), changed.mnemonic, changed.op_str)
        else:
            raise AssertionError("surviving edit")


if __name__ == "__main__":
    record([(0x2e07a00,0x2e08745),(0x2e20b00,0x2e210ef),(0x243c7c0,0x243c88f)],
           [(0x2e20d62,0x2e20dc9),(0x2e20e12,0x2e20fdd),(0x2e2100e,0x2e21030),
            (0x2e08058,0x2e08127),(0x2e081df,0x2e08234),(0x2e082e3,0x2e082f0),
            (0x2e08617,0x2e08626),(0x243c7c0,0x243c88f)],
           {0x2e20d97:("jbe","0x2e2100e"),0x2e0808b:("call","0x2e20b00"),
            0x2e0821a:("call","0x243c7c0"),0x2e08222:("jne","0x2e08617"),
            0x243c819:("mov","edx, 0x20"),0x2e08621:("jmp","0x2e08058")},
           [(0x2e20d97,1),(0x2e0821a,1),(0x2e08222,1),(0x243c819,1)])
