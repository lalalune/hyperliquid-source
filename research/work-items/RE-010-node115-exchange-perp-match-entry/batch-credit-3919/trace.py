"""Selected ELF VA instructions for RE-010 #3919. Run after make fde-index."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
from struct import unpack_from

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = sha256(data).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError(digest)
print("RE-010 #3919", digest)
for line in check_output(["readelf", "-rW", node], text=True).splitlines():
    if line.startswith(("00000000064e5b40 ", "00000000064e7810 ", "00000000064e9638 ")):
        print(line)

# First column is the unwind start. Decode from there to avoid mid-instruction starts.
sites = """
2703230 2703271 2703302 2703307 2703483 2703488 27034dc 2703542 270354a
2c6a640 2c6a651 2c6a6b5 2c6a715 2c6a779 2c6a7a0 2c6a7c9 2c6a809 2c6a831 2c6a856 2c6a85b 2c6a86f 2c6a877 2c6a8e4 2c6a905
2c3a010 2c3a01a 2c3a02f 2c3a17d 2c3a185 2c3a188
2c3cb80 2c3cb91 2c3cbad 2c3cbb4 2c3cd21 2c3cd26 2c3cd30 2c3cd35 2c3cd4c 2c3cd55 2c3cd58 2c3cd5b
2419810 2419830 24198aa 24198b1 24198cc 24198d3 2419927 241992e 2419934 241993b 2419c2b 2419ca3 2419cb4 2419cc5 2419ed1 2419edc 2419ee0 2419ee5
2c2ebc0 2c2ec54 2c2ec65 2c2ec9f 2c2ecb7 2c2ecca
44896f0 4489707 448971b 448972c 448973b 4489764 448976d 44897df 44897fc 4489862 4489883 4489912 448991c 448991f 4489b17 4489b30 4489b38 4489b3e 4489b69 4489b71 4489baf 4489c99 4489cb2 4489d52 4489d7d 4489d83 448a0ad 448a0b3 448a1e8
3c15ba0 3c15bb7 3c15bd5 3c15e58 3c15f1e 3c15f21 3c15f25 3c15f29 3c15f4e 3c16051 3c16055 3c1605c 3c16062 3c1606b 3c1606e 3c16077 3c1607e 3c16085 3c1608d 3c16095 3c1609d 3c160a0 3c160a4 3c160a8 3c160ae 3c160b3 3c160bb 3c160c5 3c160de 3c162a0
3c154d0 3c154d0 3c154d2 3c154d4 3c15539 3c15546 3c1554b 3c1554e 3c15554 3c15557 3c15561 3c15563 3c15568 3c15575 3c15579 3c1557f 3c15583 3c15589 3c1558d 3c15591 3c15599 3c155a0 3c155a3 3c155ba 3c155bd 3c155c2 3c155c6 3c155ca 3c155d2 3c155d8 3c155e5 3c155e8 3c155ed 3c155f5 3c155f8 3c15798 3c1579e 3c157a2 3c157a8 3c157ac 3c157e6 3c157ec 3c157f0 3c157f4 3c157f8
"""
ends = dict(row.split()[:2] for row in Path("work/index/node-115-fde.tsv").read_text().splitlines())
code = {}
for row in sites.strip().splitlines():
    start, *wanted = row.split()
    end = ends["0x" + start]
    print("FDE", start, end)
    listing = check_output(["objdump", "-dw", "-Mintel", "--start-address=0x" + start,
                            "--stop-address=" + end, node], text=True)
    for line in listing.splitlines():
        parts = line.split("\t")
        va = parts[0].strip().rstrip(":")
        if va in wanted:
            code[va] = bytes.fromhex(parts[1])
            print(va, code[va].hex(), parts[2].split(" <")[0].strip())
    if set(wanted) - code.keys():
        raise ValueError(set(wanted) - code.keys())

# File offset equals VA in .rodata, see sibling fill-distribution-3919/static.log.
def floating(site):
    insn = code[site]
    addr = int(site, 16) + len(insn) + int.from_bytes(insn[-4:], "little", signed=True)
    return unpack_from("<d", data, addr)[0]


assert code["4489b3e"][-1] == code["2c2ecb7"][-1] == 0x58
assert code["24198cc"][-4:] == code["2c2ec9f"][-4:] == (0x510).to_bytes(4, "little")
assert code["4489baf"][-4:] == code["4489cb2"][-4:]
assert code["2c3cd26"][-8:] == code["4489912"][-8:]
den = floating("3c15f4e")
assert den == 100000 and floating("3c155ed") == 1
n = 200 * 50000
pool = int(13 / den * n)
a, b = [int((num / den) * (pool * 100)) for num in (29000, 33333)]
print("ask", pool, "credits", a, b, pool * 100 - a - b)
print("bid reward credit", int(int(n / 2048) * .25) * 100)
