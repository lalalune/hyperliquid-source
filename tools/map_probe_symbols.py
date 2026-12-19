"""Compare Rust v0 object names in the three map drop probes."""
import re


# These probes have short, ASCII-only paths. A different Cargo crate
# disambiguator can shift the byte offsets used by later v0 backrefs.
DIGITS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
TOKENS = re.compile(r"Cs[0-9A-Za-z]{1,11}_(?=[0-9])|B[0-9A-Za-z]{0,2}_")


def portable_name(name):
    prefix, marker, path = name.partition("_R")
    if not marker or prefix not in ("", ".text.", ".rodata."):
        return name
    positions = {}
    chunks = []
    cursor = 0
    size = 0
    for m in TOKENS.finditer(path):
        for index in range(cursor, m.start()):
            positions[index] = size + index - cursor
        chunks.append(path[cursor:m.start()])
        size += m.start() - cursor
        positions[m.start()] = size
        if m[0].startswith("Cs"):
            token = "C#"
        else:
            digits = m[0][1:-1]
            offset = 0
            for c in digits:
                offset = offset * 62 + DIGITS.index(c)
            offset += bool(digits)
            if offset >= m.start() or offset not in positions:
                raise ValueError("invalid back-reference in probe symbol")
            token = f"B{positions[offset]}_"
        chunks.append(token)
        size += len(token)
        cursor = m.end()
    return prefix + marker + "".join(chunks) + path[cursor:]


def portable_packet(raw):
    # Only rewrite complete quoted v0 names, including control map keys.
    return re.sub(rb'"(?:\.(?:rodata|text)\.)?_R[a-zA-Z0-9_]+"',
                  lambda m: b'"' + portable_name(m[0][1:-1].decode()).encode() + b'"', raw)
