"""Run from the repository root. Only the independent Rust probe executes."""
from pathlib import Path
import json
import runpy

here = Path(__file__).resolve().parent
factory = here.parents[1] / "RE-012-node115-cli-command-factory"
shared = runpy.run_path(str(factory / "child-switches/check.py"))
img, span, rel, fde, run = (shared[k] for k in ("img", "span", "rel", "fde", "run"))
records = json.loads((here.parent / "records.json").read_text(encoding="utf-8"))
for start in (0x564e1a0, 0x5656bf0, 0x1638840, 0x1630c90, 0x162cee0, 0x1667540, 0x164df60):
    fde(start)

def indirect(site, target):
    slot = rel(site, b"\xff\x15")
    assert img.relative[slot] == target
    print(hex(slot), "->", hex(target))

for site in (0x564e250, 0x564e336):
    indirect(site, 0x5656bf0)
assert span(0x16318c5, 0x16318c9)[-1] == 61
assert span(0x1631b16, 0x1631b4c)[4] == 61
assert span(0x1638d2d, 0x1638d35).hex() == "a8200f8594010000"
alias_ptr = rel(0x5658d67, b"\x48\x8d\x0d")
assert alias_ptr == rel(0x5658dc6, b"\x48\x8d\x15")
span(0x5658d67, 0x5658e10)
alias = span(alias_ptr, alias_ptr+13).decode()
assert alias == "serve-eth-rpc"
lookup = span(0x1631d72, 0x1631e47)
assert rel(0x1631d8f, b"\xff\x15") == rel(0x1631deb, b"\xff\x15") == 0x64df9f8
assert lookup[0x25:0x27] == b"\x74\\"
assert lookup[0x81:0x83] == b"\x75\xdb"
assert lookup[-8:-5] == b"\x4c\x89\xe2"
indirect(0x1631e47, 0x162cee0)
assert span(0x162cef7, 0x162cf0b).hex() == "4c8b62784c8baa800000004889cf4c89e64c89ea"
indirect(0x162cf0b, 0x1667540)
assert rel(0x1667615, b"\x0f\x84") == 0x166772c
assert span(0x166772c, 0x166773d).hex() == "498b45f84883f8ff743b48ffc0498945f8"
indirect(0x16343d1, 0x164df60)
check = span(0x1650848, 0x16508b2)
assert check[:5].hex() == "488378f802" and check[16:23].hex() == "f683a800000002"
assert rel(0x16508b2, b"\xe8") == 0x1674f30
msg = rel(0x167508d, b"\x48\x8d\x35")
reason = span(msg+19, msg+85).decode().rstrip()

cases = {}
for row in records["options"]:
    if row["initialFlags"] != "0x404":
        continue
    site = int(row["registration"], 16)
    indirect(site, 0x1638840)
    data = img.read(site-300, 300)
    start = site-300+data.rindex(bytes.fromhex("488d05"))
    ptr = rel(start, b"\x48\x8d\x05")
    body = span(start, start+82)
    n = int.from_bytes(body[23:27], "little")
    assert int.from_bytes(body[78:82], "little") == n
    name = span(ptr, ptr+n).decode()
    assert name == row["longName"]
    word = int.from_bytes(body[58:62], "little")
    assert word == 0x404 and not word & 32
    def rejects(count, settings=word):
        return count >= check[4] and not settings & check[22]
    assert rejects(2) and not rejects(2, word ^ 2)
    names = [name, alias] if name == "serve-evm-rpc" else [name]
    for mode in ("run-validator", "run-non-validator"):
        for spelling in names:
            prefix = f"--chain=Testnet {mode} --{spelling}"
            for suffix in ("", "=", "=false", "==", "=--help"):
                cases[prefix+suffix] = name
            cases[prefix+" false"] = None
            for other in names:
                for suffix in ("", "=false"):
                    cases[prefix+" --"+other+suffix] = f"error The argument '--{name}"+reason
assert len(cases) == 216
run(cases)
