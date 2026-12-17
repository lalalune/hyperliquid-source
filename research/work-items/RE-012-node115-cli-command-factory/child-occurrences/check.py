"""Static #115 matched-argument evidence and offline Rust comparison."""
from pathlib import Path
import runpy

here = Path(__file__).resolve().parent
shared = runpy.run_path(str(here.parent / "child-switches/check.py"))
img, span, rel, fde, args, run = (shared[key] for key in ("img", "span", "rel", "fde", "args", "run"))
for va in (0x1630c90, 0x162cee0, 0x163a070, 0x1667540, 0x164df60, 0x1674f30):
    fde(va)
for call, target in [(0x1631c90, 0x163a070), (0x1631e47, 0x162cee0),
                     (0x162cf0b, 0x1667540), (0x163a239, 0x1667540),
                     (0x16343d1, 0x164df60)]:
    slot = rel(call, b"\xff\x15")
    print(hex(slot), "->", hex(img.relative[slot]))
    assert img.relative[slot] == target
span(0x16675ef, 0x166761b)
assert rel(0x1667615, b"\x0f\x84") == 0x166772c
assert span(0x166772c, 0x166773d).hex() == "498b45f84883f8ff743b48ffc0498945f8"
span(0x164ffca, 0x164ffe9)
span(0x16500ad, 0x1650196)
span(0x16501e6, 0x1650279)
span(0x1651144, 0x165117f)
assert span(0x1651585, 0x165159a)[:3] == b"\xffP("
assert rel(0x165159a, b"\x0f\x85") == 0x1652c1a
span(0x1652c1a, 0x1652c70)
assert span(0x16515ff, 0x1651615)[5:9].hex() == "4883c018"
assert rel(0x1651615, b"\x0f\x85") == 0x165117f
span(0x165161b, 0x165162a)
span(0x1651730, 0x1651766)
limits = {}
for kind, va, call in [(0, 0x1650848, 0x16508b2), (32, 0x1651a06, 0x1651a70)]:
    code = span(va, call)
    assert code[:4].hex() == "488378f8"
    assert rel(va+10, b"\x0f\x82") == rel(va+23, b"\x0f\x85") == 0x16500ad
    assert code[16:22].hex() == ("f685a0010000" if kind else "f683a8000000")
    limits[kind] = code[4], code[22]
    assert rel(call, b"\xe8") == 0x1674f30
ptr = rel(0x167508d, b"\x48\x8d\x35")
fmt = span(ptr, ptr+85)
assert fmt[:2] == b"\xc0\x0f" and fmt[17:19] == b"\xc0B"
reason = fmt[19:].decode().rstrip()
assert span(0x167516b, 0x167516f).hex() == "c643300d"

def value(key):
    return {"wei": "1", "validator": "01"*20, "signer": "02"*20,
            "node-ip": "127.0.0.1", "commission-bps": "10",
            "disable-delegations": "true"}.get(key, "file")

cases = {}
for a in args:
    cmd, name = a["command"], a["argument"]
    flags = int(a["rawFlags"], 16)
    call = int(a["registration"], 16)
    assert img.relative[rel(call, b"\xff\x15")] == 0x1638840
    assert img.read(int(a["namePointer"], 16), len(name)).decode() == name
    data = img.read(call-600, 600)
    pos = max(data.rfind(bytes.fromhex("c78424"+offset)) for offset in ("10020000", "60040000", "b0060000", "000a0000"))
    assert pos >= 0 and int.from_bytes(data[pos+7:pos+11], "little") == flags, name
    span(call-600+pos, call-600+pos+11)
    limit, mask = limits[flags & 32]
    def rejects(n, word=flags, threshold=limit):
        return n >= threshold and not word & mask
    assert rejects(2) and not rejects(2, flags ^ mask) and not rejects(2, threshold=limit+1)
    others = ["--"+b["argument"]+"="+value(b["argument"]) for b in args
              if b["command"] == cmd and b != a and b["requiredNameAppendBit"]]
    prefix = " ".join(["--chain=Testnet", cmd, *others])
    for count in (1, 2, 3):
        tokens = ["--"+name+((" " if j == 1 else "=")+value(name) if flags & 32 else "")
                  for j in range(count)]
        expected = (f"error The argument '--{name}"+reason if rejects(count)
                    else ("" if flags & 32 else name))
        cases[" ".join([prefix, *tokens])] = expected
assert len(cases) == 72
for text in ("bad", "18446744073709551616"):
    for pair in [(text, "2"), ("2", text)]:
        reason = ("invalid digit found in string" if text == "bad" else "number too large to fit in target type")
        cases[f"--chain=Testnet staking-deposit --wei={pair[0]} --wei={pair[1]}"] = (
            f'error invalid value "{text}" for --wei: {reason}')
run(cases)
