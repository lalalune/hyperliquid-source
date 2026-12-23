import sys, struct
sys.path.insert(0, "tools")
from elf_index import sections
d = open("artifacts/node/115/hl-node", "rb").read()
t = [s for s in sections(d) if s["name"] == ".text"][0]
want = int(sys.argv[1], 16)
base, off, size = t["address"], t["offset"], t["size"]
code = d[off:off + size]
i = code.find(b"\xe8")
while i != -1:
    if i + 5 <= len(code):
        rel = struct.unpack_from("<i", code, i + 1)[0]
        if base + i + 5 + rel == want:
            print("call at", hex(base + i))
    i = code.find(b"\xe8", i + 1)
