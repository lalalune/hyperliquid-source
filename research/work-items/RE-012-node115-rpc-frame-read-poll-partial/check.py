"""Compare the rebuilt RPC frame-read poll with node #115, instruction by instruction.

Run from anywhere: check.py TARGET_DIR [--write | --diff]. Without a flag it
fails if the result differs from records.json. This is a partial: the bodies
are NOT equal, and no window is registered from this packet.
"""
import difflib
import hashlib
import json
import pathlib
import re
import struct
import sys

from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM

HERE = pathlib.Path(__file__).resolve().parent
NODE = HERE.parents[2] / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x5AB4390, 0x5AB5B4D
REGISTER = re.compile(r"\b(r[a-z0-9]+|e[a-z]{2}|[a-d]l|[sd]il|[a-d]x|xmm\d+|[sb]pl|bp|di|si)\b")
STACK = re.compile(r"\[(rsp|rbp)( [+-] 0x[0-9a-f]+)?\]")


def native():
    data = NODE.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit("wrong node binary")
    offset = struct.unpack_from("<Q", data, 0x20)[0]
    size, count = struct.unpack_from("<HH", data, 0x36)
    for index in range(count):
        kind, _, start, address, _, length = struct.unpack_from("<IIQQQQ", data, offset + index * size)
        if kind == 1 and address <= START and END <= address + length:
            return data[start + START - address : start + END - address]
    raise SystemExit("window is not mapped")


def rebuilt(target):
    found = []
    for path in sorted((target / "release/deps").glob("frames*.o")):
        data = path.read_bytes()
        offset = struct.unpack_from("<Q", data, 0x28)[0]
        count = struct.unpack_from("<H", data, 0x3C)[0]
        sections = [struct.unpack_from("<IIQQQQIIQQ", data, offset + i * 64) for i in range(count)]
        for section in sections:
            if section[1] != 2:
                continue
            names = sections[section[6]][4]
            for at in range(section[4], section[4] + section[5], 24):
                name, info, _, index, value, size = struct.unpack_from("<IBBHQQ", data, at)
                text = data[names + name : data.index(b"\0", names + name)].decode()
                if info & 15 == 2 and size and "10read_bytes" in text and "closure" in text:
                    start = sections[index][4] + value
                    found.append(data[start : start + size])
    if len(found) != 1:
        raise SystemExit(f"expected one rebuilt poll, found {len(found)}")
    return found[0]


def instructions(code, base, loose):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    out = []
    for item in decoder.disasm(code, base):
        text = f"{item.mnemonic} {item.op_str}"
        branch = item.group(CS_GRP_JUMP) or item.group(CS_GRP_CALL)
        if branch and item.operands[0].type == X86_OP_IMM:
            inside = base <= item.operands[0].imm < base + len(code)
            text = item.mnemonic + (" inside" if item.group(CS_GRP_JUMP) and inside else " outside")
        text = re.sub(r"\[rip [+-] 0x[0-9a-f]+\]", "[rip]", text)
        if loose:
            text = REGISTER.sub("R", STACK.sub("[sp]", text))
        out.append((item.address, text))
    return out


def compare(target, show=False):
    left, right = native(), rebuilt(target)
    result = {"native_bytes": len(left), "rebuilt_bytes": len(right), "raw_equal": left == right}
    for key, loose in (("equal_instructions", False), ("equal_ignoring_registers_and_stack_slots", True)):
        a, b = instructions(left, START, loose), instructions(right, 0, loose)
        match = difflib.SequenceMatcher(None, [x[1] for x in a], [x[1] for x in b], autojunk=False)
        result["native_instructions"], result["rebuilt_instructions"] = len(a), len(b)
        result[key] = sum(block.size for block in match.get_matching_blocks())
        if show and loose:
            for tag, i1, i2, j1, j2 in match.get_opcodes():
                if tag != "equal":
                    for at, text in a[i1:i2]:
                        print(f"N {at:x} {text}")
                    for at, text in b[j1:j2]:
                        print(f"R {at:x} {text}")
    return result


def main():
    result = compare(pathlib.Path(sys.argv[1]).resolve(), "--diff" in sys.argv)
    if "--write" in sys.argv:
        (HERE / "records.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
    if json.loads((HERE / "records.json").read_text()) != result:
        raise SystemExit("result differs from records.json")


if __name__ == "__main__":
    main()
