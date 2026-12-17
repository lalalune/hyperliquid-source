"""Project #115 owned callback and count outcomes onto the reconstructed CLI."""
from pathlib import Path
import runpy
from itertools import product

here = Path(__file__).resolve().parent
shared = runpy.run_path(str(here.parents[1] / "RE-012-node115-cli-command-factory/child-switches/check.py"))
img, span, rel, fde, run = (shared[k] for k in ("img", "span", "rel", "fde", "run"))
for start in (0x5656bf0, 0x163a070, 0x164df60, 0x564e0f0, 0x5659830):
    fde(start)
for call, callee in ((0x1631c90, 0x163a070), (0x163a239, 0x1667540),
                     (0x16343d1, 0x164df60), (0x5657fc5, 0x1638840), (0x565949c, 0x1638840)):
    slot = rel(call, b"\xff\x15")
    assert img.relative[slot] == callee
    print(hex(slot), "->", hex(callee))
span(0x16510cd, 0x165117f)
dispatch = span(0x1651585, 0x165159a)
assert dispatch[:3].hex() == "ff5028"
assert rel(0x165159a, b"\x0f\x85") == 0x1652c1a
assert span(0x1651604, 0x1651615)[:4].hex() == "4883c018"
assert rel(0x1651615, b"\x0f\x85") == 0x165117f
check = span(0x1651a06, 0x1651a70)
assert check[:5].hex() == "488378f802" and check[16:23].hex() == "f685a001000002"
assert rel(0x1651a70, b"\xe8") == 0x1674f30
msg = rel(0x167508d, b"\x48\x8d\x35")
repeat = span(msg+19, msg+85).decode().rstrip()
names = []
for start, bind, callback in ((0x5657ec0, 0x5657f4c, 0x564e0f0),
                              (0x565932f, 0x56593d2, 0x5659830)):
    ptr = rel(start, b"\x4c\x8d\x3d")
    body = span(start, bind+15)
    n = int.from_bytes(body[23:27], "little")
    names.append(span(ptr, ptr+n).decode())
    word = int.from_bytes(body[58:62], "little")
    assert word == 0x424 and not word & check[22] and (word ^ 2) & check[22]
    table = rel(bind, b"\x48\x8d\x05")
    print(names[-1], hex(table), hex(img.relative[table+dispatch[2]]))
    assert img.relative[table+dispatch[2]] == callback != img.relative[table+24]
span(0x565945e, 0x565949c)
span(0x564e0f0, 0x564e176)
code = span(0x5659830, 0x5659963)
assert [code[i] for i in (0x1a,0x24,0x2a)] == [21,14,7]

def overlap(left, right, offset):
    assert left[offset:] == right[:len(left)-offset]
    return (left[:offset]+right).decode()

def vector(pc, op):
    ptr = rel(pc, bytes.fromhex(op))
    return span(ptr, ptr+16)

styles = (overlap(code[46:50], code[53:57], 3),
          overlap(code[71:79], code[84:92], 6),
          overlap(vector(0x565993a,"660f7405"), vector(0x5659932,"660f740d"), 5))
assert list(map(len,styles)) == [7,14,21]
reason = overlap(vector(0x56598e6,"0f1005"), vector(0x56598da,"0f1005"), 10)
print(styles, reason)
states, style = names
cases = {}
for mode in ("run-validator", "run-non-validator"):
    for name, samples in ((states, ("", "abc", "00")), (style, (*styles, "", "Actions", "recent-actionX", styles[2][:-1]+"X"))):
        for seq in [*(product(samples, repeat=1)), *product(samples, repeat=2),
                    (samples[0], samples[1], samples[-1]), (samples[-1], samples[1], samples[0])]:
            tokens = [f"--{name}"+(" " if i == 1 and v else "=")+v for i,v in enumerate(seq)]
            bad = next((v for v in seq if name == style and v not in styles), None)
            if bad is not None:
                expected = f'error {reason} for --{name}: "{bad}"'
            elif len(seq) >= check[4]:
                expected = f"error The argument '--{name}"+repeat
            else:
                expected = ""
            cases[" ".join(["--chain=Testnet",mode,*tokens])] = expected
assert len(cases) == 144
run(cases)
