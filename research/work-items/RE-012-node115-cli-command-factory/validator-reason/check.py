import hashlib
import subprocess as sp
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, "tools")
import node_runtime_cli_validators_115 as elf

img = elf.load()
bounds = elf.extents(img)
print(elf.SHA)


def span(start, end):
    raw = img.read(start, end-start)
    print(hex(start), raw.hex())
    return raw


def fde(start):
    print("FDE", hex(start), hex(bounds[start]))


def rel(start, opcode):
    raw = span(start, start+len(opcode)+4)
    assert raw.startswith(opcode)
    return start+len(raw)+int.from_bytes(raw[-4:], "little", signed=True)


def compare(name, cases):
    inputs = "".join(s+"\n" for s in cases).encode()
    expected = [v for v in cases.values() for _ in range(2)]
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp)/"probe"
        lib = Path(sys.argv[1])/"debug"
        sp.run(["rustc", "--edition=2024", Path(__file__).with_name("probe.rs"),
                "-L", lib/"deps", "--extern", f"hl_node={lib}/libhl_node.rlib",
                "-o", exe], check=True)
        result = sp.check_output([exe, name], input=inputs)
    actual = result.decode().splitlines()
    print(name, "input", hashlib.sha256(inputs).hexdigest(), "output", hashlib.sha256(result).hexdigest())
    print(actual[:12])
    print("decisions", len(expected), "mismatches", sum(a != b for a,b in zip(actual, expected, strict=True)))
    assert actual == expected


if __name__ == "__main__":
    fde(0x5654920)
    assert span(0x5654953, 0x5654964).hex() == "488b7c2458488b07ff1066c7442450b300"
    slot = rel(0x56549a8, b"\xff\x15")
    start = img.relative[slot]
    print(hex(slot), "->", hex(start))
    assert start == 0x46ef710
    fde(start)
    assert span(start, start+7).hex() == "4883ec380fb707"
    table = rel(start+7, b"\x48\x8d\x0d")
    assert span(start+14, start+23).hex() == "486304814801c8ffe0"

    def arm(tag):
        return table+int.from_bytes(span(table+4*tag, table+4*tag+4), "little", signed=True)

    case = arm(179)
    assert start <= case < case+29 <= bounds[start]
    assert arm(178) != case
    assert span(case, case+11).hex() == "488b3e488b4608488b4018"
    address = rel(case+11, b"\x48\x8d\x35")
    tail = span(case+18, case+29)
    assert tail[0] == 0xba and tail[5:].hex() == "4883c438ffe0"
    size = int.from_bytes(tail[1:5], "little")
    message = span(address, address+size).decode()
    assert message == "Parse CValidator"
    assert img.read(address, size-1).decode() != message
    print("neighbor tag and truncated write detected")
    valid = "Ab"*20
    cases = dict.fromkeys(["bad", "1"+valid, "0X"+valid, "é"+valid], message)
    for i in range(40):
        for c in "gG+ \t":
            cases[valid[:i]+c+valid[i+1:]] = message
    cases.update(dict.fromkeys([valid, "0x"+valid, "00"+valid], "ok"))
    compare("validator", cases)
