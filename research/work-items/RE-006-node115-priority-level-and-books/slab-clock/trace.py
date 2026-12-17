"""RE-006 #3915. Static #115 direct caller and slot-copy witnesses."""
import re
import struct
from hashlib import sha256
from pathlib import Path
from subprocess import check_output

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = sha256(data).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError(digest)
print("RE-006 #3915 Linux x86-64 #115", digest)
section, = (s for s in check_output(["readelf", "-WS", node], text=True).splitlines()
            if " .text " in s)
print(section.rstrip())
va, offset, size = (int(x, 16) for x in section.split()[3:6])
code = data[offset:offset + size]
hits = [va + m.start() for m in re.finditer(b"[\xe8\xe9]", code[:-4])
        if va + m.start() + 5 + struct.unpack_from("<i", code, m.start() + 1)[0] == 0x23ebea0]
print("rel32 candidates", *map(hex, hits))
reloc, = (s for s in check_output(["readelf", "-rW", node], text=True).splitlines()
          if s.startswith("00000000064df508 "))
print(reloc.rstrip())

# Inclusive instruction starts. The common tail is in ../caller-times.
samples = {
    "23e0ef0": "23e0f01 23e1c1d 23e1c57 23e1d1b 23e1e4b 23e1f0b-23e1f21 "
               "23e1f56-23e1f59 23e1f8b-23e1fbe 23e203d-23e2052 23e247c "
               "23e24c2 23e24cc 23e24f5 23e255f-23e2564 23e25ae 23e25d9 "
               "23e25fb 23e2603 23e2643 23e273d 23e2790-23e27a2",
    "23e3b40": "23e3b8a 23e3d57-23e3e09 23e3e66 23e3eb2 23e3ec2-23e3ec7",
    "23e3f40": "23e3f8a 23e4157-23e415f 23e4266 23e42b2 23e42c2-23e42c7",
    "23ea310": "23ea321 23ea4a8-23ea4b0 23ea4ca 23ea50e-23ea514 23ea64b "
               "23ea659-23ea65e 23ea6a4-23ea6a9 23ea714-23ea71d 23ea749-23ea74d "
               "23ea784-23ea7b2 23ea7ec 23ea8da-23ea8e3 23ea8fb-23ea90b",
    "23ebea0": "23ebec5 23ebf04 23ebf09 23ebf39-23ebf3b 23ebf52 23ebfc1-23ebfca "
               "23ec004 23ec066 23ede37-23edea3 23ee228-23ee233",
    "2a82220": "2a8222e 2a82237 2a82243-2a82248 2a8228f-2a82293 2a822cc-2a822d0",
    "23cd2d0": "23cd2ef-23cd2f2 23cd4f4-23cd507 23cd582-23cd5a6",
    "23fea20": "23fec90-23fecb1 23ff22d-23ff239 23ff385 23ff395",
}
rows = Path("work/index/node-115-fde.tsv").read_text().splitlines()
ops = {}
for start, spans in samples.items():
    row, = (s for s in rows if s.startswith("0x" + start + "\t"))
    print(row)
    dump = check_output(["objdump", "-dw", "-Mintel", "--start-address=0x" + start,
                         "--stop-address=" + row.split()[1], node], text=True)
    lines = {s.split(":")[0].strip(): s.split(" <")[0].rstrip()
             for s in dump.splitlines() if "\t" in s}
    ops.update(lines)
    for span in spans.split():
        ends = span.split("-")
        assert all(x in lines for x in ends)
        for addr, line in lines.items():
            if ends[0] <= addr <= ends[-1]:
                print(line)
assert hits == [0x23e27a2, 0x23e3ec7, 0x23e42c7, 0x23ea90b]
assert all(ops[f"{site:x}"].endswith("call   23ebea0") for site in hits)
a, b, length = 0x23e3d57 - va, 0x23e4157 - va, 0x23e3e0d - 0x23e3d57
assert code[a:a+length] == code[b:b+length]
print("Builder clock sequences equal without masks:", length, "bytes")
