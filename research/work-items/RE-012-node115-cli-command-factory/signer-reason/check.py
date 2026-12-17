"""Follow signer reader errors through the two levels of dynamic dispatch."""
import sys
from pathlib import Path
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"validator-reason"))
from check import compare, fde, img, rel, span

for start in [0x5654a90, 0x150d640, 0x1456ae0, 0x1455e50, 0x5c4da30, 0x5c4dab0]:
    fde(start)
assert img.relative[rel(0x5654ab1, b"\xff\x15")] == 0x150d640
span(0x5654ab7, 0x5654ac7)
span(0x5654ae2, 0x5654b0e)
assert rel(0x5654b09, b"\xe8") == 0x1456ae0
span(0x1456af4, 0x1456b48)
assert rel(0x1456b0d, b"\x48\x8d\x05") == 0x1455e50
assert span(0x1455e50, 0x1455e60).hex() == "488b07488b4f08488b49204889c7ffe1"


def dispatch(site, builder, expected):
    ctor = rel(site, b"\xe8")
    span(ctor, builder+5)
    make = rel(builder, b"\xe8")
    table = rel(make+5, b"\x48\x8d\x05")
    get = img.relative[table+8]
    assert span(get, get+4).hex() == "488d4738"
    dyn = rel(get+4, b"\x48\x8d\x15")
    display = img.relative[dyn+32]
    print("ctor, allocation, table, getter, dyn, display", *map(hex, [ctor, make, table, get, dyn, display]))
    assert display == expected and img.relative.get(dyn+24) != display
    if display != 0x5c4da30:
        span(display, display+20)


dispatch(0x150d852, 0x14cbe64, 0x15e7b20)
dispatch(0x150d8e0, 0x14cbe11, 0x15e7b40)
dispatch(0x150d920, 0x14ccace, 0x5c4da30)
print("adjacent vtable slot rejected for all three")
span(0x150d654, 0x150d6ac)
span(0x150d727, 0x150d780)
span(0x150d7a2, 0x150d80e)
span(0x150d83c, 0x150d92c)
assert rel(0x150d679, b"\x0f\x82") == 0x150d85c
assert rel(0x150d690, b"\x0f\x8e") == 0x150d846
assert rel(0x150d6a6, b"\x0f\x85") == 0x150d895
split = span(rel(0x150d846, b"\x48\x8d\x3d"), 0x465c47).decode()
assert img.read(0x150d84d, 5) == bytes.fromhex("be0f000000")


def literal(site):
    address = rel(site, b"\x48\x8d\x05")
    length = int.from_bytes(img.read(site+17, 4), "little")
    assert length & 1
    assert rel(site+31, b"\x48\x8d\x05") == 0x14ce760
    return span(address, address+(length >> 1)).decode()


short = literal(0x150d85c)
pad = literal(0x150d895)
span(0x14ce760, 0x14ce7a1)
assert img.relative[0x64e0120] == 0x1688720
span(0x1688720, 0x1688737)
assert span(0x43b857, 0x43b859) == b"\xc0\0"
assert img.relative[0x64e0b90] == 0x5c4dab0
span(0x5c4dbce, 0x5c4dbf3)
span(0x5c4dd2d, 0x5c4dd40)
span(0x5c4ddfa, 0x5c4de35)
span(0x5c4da30, 0x5c4daac)
addr = rel(0x5c4da40, b"\x48\x8d\x35")
length = span(addr, addr+20).decode()
template = rel(0x5c4da95, b"\x48\x8d\x15")
raw = span(template, template+38)
assert raw[0] == 19 and raw[20:22] == b"\xc0\x0e" and raw[36:] == b"\xc0\0"
assert img.relative[0x64dfee8] == 0x168a370 and img.relative[0x64df6c8] == 0x1689420


def bad(ch, pos):
    return raw[1:20].decode()+ch+raw[22:36].decode()+str(pos)


digits = "Ab"*20
cases = {"bad": short, "0x"+"a"*39: short, "1"+digits: pad, "é"+digits: pad,
         "1é"+digits[1:]: split, "0x0x"+digits[2:]: length, digits: "ok",
         "0x00"+digits: "ok", "0x00"+"0x"+"g"*38: bad("g", 0)}
for i in range(40):
    for prefix in ["", "0x", "000", "0x00"]:
        for ch in ["g", "+", "'", "é", "🦊", " ", "\t"]:
            end = i+len(ch.encode())
            if end <= 40:
                cases[prefix+digits[:i]+ch+digits[end:]] = length if ch.isspace() else bad(ch, i)
        if i:
            cases[prefix+" "+digits[1:i]+"!"+digits[i+1:]] = bad("!", i)
compare("signer", cases)
