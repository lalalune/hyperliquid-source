"""Follow six direct #115 paths from named Bridge2 fields to u/n writers."""
import copy
import hashlib
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as x  # noqa: E402

FIELDS = [(0x80, b"withdrawal_signatures"), (0xB8, b"withdrawal_finalized_votes"),
          (0x1A0, b"finished_withdrawal_to_time")]
# Call or tail-jump instruction VAs. Each destination must be the start of
# the FDE containing the next instruction, or the specified leaf.
ROUTES = {
    0x5AFD6B0: [
        [0x5AFB766, 0x5B678CA, 0x537343F, 0x507FFA8, 0x50372ED],
        [0x5AFB77E, 0x5B66DDA, 0x5372F7F, 0x5088A28, 0x505751D],
        [0x5AFB796, 0x5B66144, 0x5093B14, 0x501169D],
    ],
    0x44D46B0: [
        [0x44D2924, 0x44F4A5A, 0x36845DF, 0x4648BC8, 0x4626A1D],
        [0x44D293C, 0x44F488A, 0x3685CBF, 0x4642468, 0x461B05D],
        [0x44D2954, 0x44F4D94, 0x46490B4, 0x46253ED],
    ],
}


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def paths(image):
    ops = {}

    def insn(va):
        start, end = image.fde(va)
        if start not in ops:
            rows = {}
            for r in x.decode_range(image, start, end):
                require(start <= r.va < end, f"decoded row outside FDE {r.va:#x}")
                require(r.va not in rows, f"duplicate decoded row {r.va:#x}")
                rows[r.va] = r
            ops[start] = rows
        return ops[start][va]

    def operand(va, op, reg, value):
        r = insn(va)
        require((r.op, r.a, r.b) == (op, ("r", reg), value), hex(va))

    def key(va, size_at, text):
        row = insn(va)
        require(row.op == "lea" and row.rip_at and row.a == ("r", x.RSI), hex(va))
        offset = image.offset(row.b[4])
        require(image.blob[offset:offset + len(text)] == text, text)
        operand(size_at, "mov", x.RDX, ("i", len(text)))

    def mem(reg, disp):
        return ("m", reg, None, 1, disp, False)

    lines = []
    for leaf, routes in ROUTES.items():
        for (disp, text), sites in zip(FIELDS, routes, strict=True):
            functions = [image.fde(site)[0] for site in sites] + [leaf]
            operand(functions[0] + 25, "mov", x.RBX, ("r", x.RDI))
            operand(sites[0] - 10, "lea", x.RSI, mem(x.RBX, disp))
            key_at = functions[1] + (8 if disp == 0x1A0 else 20)
            key(key_at, key_at + 7, text)
            for site, dest in zip(sites, functions[1:], strict=True):
                edge = insn(site)
                require(edge.op in ("call", "jmp") and edge.target == dest, hex(site))
            operand(sites[-1] - 13, "mov", x.RDI, mem(x.RSP, 96))
            operand(sites[-1] - 3, "mov", x.RSI, ("r", x.R12))
            lines.append(f"{disp:#x} {text.decode()} " + " -> ".join(map(hex, functions)))
    for at, size in ((0x5AFD6FE, 0x5AFD708), (0x44D4704, 0x44D470E)):
        key(at, size, b"u")
    for at, size in ((0x5AFD781, 0x5AFD78B), (0x44D478B, 0x44D4795)):
        key(at, size, b"n")
    for off in (0x5AFD71C, 0x44D4722):
        operand(off, "lea", x.RDX, mem(x.RBX, 8))
        operand(off + 73, "mov", x.RSI, ("i", 42))
        operand(off + 78, "mov", x.RCX, ("i", 20))
    require(insn(0x5AFD772).target == 0x4E1C140 and insn(0x44D4778).target == 0x3EE7590, "u helpers")
    operand(0x44D47DC, "mov", x.RSI, mem(x.RBX, 0))
    operand(0x5AFD790, "mov", x.RCX, ("r", x.RBX))
    require(insn(0x5AFD793).target == 0x506B0F0, "n helper")
    operand(0x506B0FB, "mov", x.R14, ("r", x.RCX))
    operand(0x506B139, "mov", x.RDI, mem(x.R14, 0))
    require(insn(0x44D47DC).width == insn(0x506B139).width == 8, "n width")
    return lines


def main():
    image = x.load_image()
    print(hashlib.sha256(image.blob).hexdigest())
    for line in paths(image):
        print(line)
    # Independent scan of E8/E9 rel32 encodings; every hit must have been decoded above.
    text = image.named[".text"]
    blob = image.blob[text["offset"]:text["offset"] + text["size"]]
    hits = {va: [] for va in ROUTES}
    for m in re.finditer(b"[\xe8\xe9]", blob):
        if m.start() + 5 <= len(blob):
            site = text["address"] + m.start()
            to = site + 5 + struct.unpack_from("<i", blob, m.start() + 1)[0]
            if to in hits:
                hits[to].append(site)
    for leaf, routes in ROUTES.items():
        require(hits[leaf] == sorted(route[-1] for route in routes), hex(leaf))

    # Cross the first two field writers. Both ultimately reach the same
    # leaf, so a check of endpoints alone would miss this change.
    changed = copy.copy(image)
    changed.blob = bytearray(image.blob)
    for routes in ROUTES.values():
        site = routes[0][0]
        other = image.fde(routes[1][1])[0]
        offset = image.offset(site) + 1
        struct.pack_into("<i", changed.blob, offset, other - site - 5)
        try:
            paths(changed)
        except ValueError as error:
            require(str(error) == hex(site), error)
        else:
            raise ValueError("accepted the wrong withdrawal field")
        changed.blob[offset:offset + 4] = image.blob[offset:offset + 4]
        print(f"{site:#x} rejected transfer to {other:#x}")


if __name__ == "__main__":
    main()
