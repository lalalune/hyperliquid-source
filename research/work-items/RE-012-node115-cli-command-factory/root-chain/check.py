"""Root validation after successful recursive parse, Linux x86-64 node #115."""
from pathlib import Path
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "validator-reason"))
from check import img, span, rel, fde


def compare(cases):
    lib = Path(sys.argv[1]) / "debug"
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "probe"
        sp.run(["rustc", "--edition=2024", here / "probe.rs", "-L", lib / "deps",
                "--extern", f"hl_node={lib}/libhl_node.rlib", "-o", exe], check=True)
        lines = sp.check_output([exe], input="".join(s+"\n" for s in cases), text=True)
    misses = [0, 0]
    for (args, expected), row in zip(cases.items(), lines.splitlines(), strict=True):
        print(args, repr(expected), repr(row))
        for i, actual in enumerate(row.split("\t")):
            misses[i] += actual != expected
        assert row.count("\t") == 1
    print(len(cases), "cases per parser, mismatches hl-node, node-runtime", misses)
    assert not any(misses)


if __name__ == "__main__":
    for pc in (0x564d700, 0x564df90, 0x1630c90, 0x164df60):
        fde(pc)
    assert rel(0x1633e56, b"\xe8") == 0x1630c90
    assert span(0x1633e5b, 0x1633e6d)[5:15].hex() == "48b80000000000000080"
    assert rel(0x1633e6d, b"\x0f\x85") == 0x163451b
    assert span(0x163451b, 0x16345d2)[0x84:0x87].hex() == "488918"
    assert rel(0x16345bf, b"\x0f\x84") == 0x1634be0
    assert span(0x1634bd8, 0x1634bf7)[-1] == 0xc3
    assert img.relative[rel(0x16343d1, b"\xff\x15")] == 0x164df60
    assert rel(0x16343d7, b"\xe9") == 0x1634be0
    ptr = rel(0x564d9a0, b"\x48\x8d\x2d")
    name = span(ptr, ptr+5).decode()
    flags = int.from_bytes(span(0x564d9d3, 0x564d9de)[-4:], "little")
    assert img.relative[rel(0x564daa5, b"\xff\x15")] == 0x1638840
    vt = rel(0x564da2c, b"\x48\x8d\x05")
    dispatch = span(0x1651585, 0x165159a)
    assert img.relative[vt+dispatch[2]] == 0x564df90 != img.relative[vt+24]
    assert rel(0x165159a, b"\x0f\x85") == 0x1652c1a
    assert rel(0x1651615, b"\x0f\x85") == 0x165117f
    check = span(0x1651a06, 0x1651a70)
    assert flags == 0x425 and not flags & check[22] and (flags ^ 2) & check[22]
    assert rel(0x1651a70, b"\xe8") == 0x1674f30
    msg = rel(0x167508d, b"\x48\x8d\x35")
    repeat = span(msg+19, msg+85).decode().rstrip()
    code = span(0x564df90, 0x564e0e9)
    valid = [(code[36:40]+code[48:49]).decode()]
    for i in (59, 82, 105):
        assert code[i+3] == code[i+7]
        valid.append((code[i:i+3]+code[i+7:i+11]).decode())
    assert list(map(len, valid)) == [code[32]]+[code[26]]*3
    left = rel(0x564e05c, bytes.fromhex("0f1005"))
    right = rel(0x564e050, bytes.fromhex("0f1005"))
    assert right-left == 10
    reason = span(left, right+16).decode()
    print(name, valid, reason)
    cases = {}
    for values in [*( (v,) for v in valid+["", "testnet", "X", "LocalX"]),
                   *((a,b) for a in valid+["wrong"] for b in valid+["bad"]),
                   (*valid[:2], "oops"), ("wrong","bad","oops")]:
        bad = next((v for v in values if v not in valid), None)
        prefix = " ".join("--"+name+(" " if i == 1 else "=")+v for i,v in enumerate(values))
        result = (f'{reason} for --{name}: "{bad}"' if bad is not None else
                  f"The argument '--{name}"+repeat if len(values) >= check[4] else values[0])
        for mode in ("run-validator", "run-non-validator"):
            cmd = prefix+" "+mode
            cases[cmd] = result
            cases[cmd+" --replica-cmds-style=X"] = f'{reason} for --replica-cmds-style: "X"'
            cases[cmd+" --serve-info --serve-info"] = "The argument '--serve-info"+repeat
    compare(cases)
