"""List the TypeId constants returned by `type_id` functions of node #115 (static read)."""
import hashlib, re, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("node #115 SHA-256 mismatch")
    shoff, = struct.unpack_from("<Q", data, 40)
    size, count, names = struct.unpack_from("<HHH", data, 58)
    rows = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * size) for i in range(count)]
    label = lambda r: data[rows[names][4] + r[0]:data.index(b"\0", rows[names][4] + r[0])].decode()
    return data, {label(r): (r[3], r[4], r[5]) for r in rows}


def constants(data, sections):
    """16-byte constant -> start addresses of `movups xmm0,[rip+d]; movups [rdi],xmm0; ...ret` bodies."""
    base, off, size = sections[".text"]
    text, found = data[off:off + size], {}
    for m in re.finditer(rb"\x0f[\x10\x28]\x05(.{4})", text, re.S):
        tail = text[m.end():m.end() + 8]
        if b"\xc3" not in tail or (b"\x0f\x11\x07" not in tail and b"\x0f\x29\x07" not in tail):
            continue
        at = base + m.start() + 7 + struct.unpack("<i", m[1])[0]
        for va, fo, length in sections.values():
            if va and va <= at and at + 16 <= va + length:
                value = data[fo + at - va:fo + at - va + 16]
                if any(value):  # one all-zero constant is returned too; it is no TypeId
                    found.setdefault(value.hex(), []).append(base + m.start())
                break
    return found


if __name__ == "__main__":
    table = constants(*load())
    for value in sorted(table, key=lambda v: table[v][0]):
        print(value, len(table[value]), hex(table[value][0]))
    print(f"{len(table)} constants, {sum(map(len, table.values()))} functions", file=sys.stderr)
