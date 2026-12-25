"""RE-007 #3916. Compare the branch form of both #115 price selections."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import struct
import tempfile

import credit
from credit import A, CSE, MOVE, P, d, decode, elf, events, joined, legs, need, placed, reader, uw


def source(root):
    src = credit.source(root)
    math = root/"math.rs"
    text = math.read_text()
    start = text.index("let bound =")
    end = text.index("let exposure", start)
    need(text[start:end].count("cap < price") == 1, "original selection")
    math.write_text(text[:start] + """let bound = match (delta > 0, cap.cmp(&price)) {
                    (true, std::cmp::Ordering::Greater) | (false, std::cmp::Ordering::Less) => price,
                    _ => cap,
                };
                """ + text[end:])
    return src


# Object half-open interval, target offset. Local branch operands are
# compared by their two endpoints. No local displacement is a RELA field.
RUNS = [(0x66, 0x6f, 0x66), (0x21d, 0x23e, 0x8c7), (0x440, 0x498, 0x419),
        (0x58a, 0x598, 0x514), (0x6ae, 0x6b4, 0x619)]


def compare(code, raw, verbose=False):
    x, y = decode(code), decode(raw)
    pairs = {0x6f: 0x6f, 0x498: 0x471, 0x598: 0x522}
    starts = set()
    for a, b, c in RUNS:
        need(a in x and b in x and c in y and c+b-a in y, "run bounds")
        for pc in x:
            if a <= pc < b:
                pairs[pc] = c+pc-a
                starts.add(pc)
    # A separate path after a close in the object. Target falls through
    # to the existing zero-size load. Rust uses a new load and two jumps.
    legs.block(x, 0x40c, 0x41e, "test r14, r14", "je 0x506", "test r15, r15", "je 0x5bd")
    legs.block(x, 0x5bd, 0x5d8, "xor ebx, ebx", "mov rcx, r14", "mov r14, qword ptr [rsp + 0x80]",
               "test rcx, rcx", "jg 0x451", "jmp 0x230")
    legs.block(y, 0x3ef, 0x3f8, "test rbx, rbx", "je 0x8c2")
    legs.block(y, 0x8c2, 0x8c7, "test rcx, rcx", "je 0x8e8")
    legs.block(x, 0x498, 0x49b, "mov rdx, r15")
    legs.block(y, 0x481, 0x484, "mov rdx, r12")
    edges = []
    for pc in sorted(starts):
        i, j = x[pc], y[pairs[pc]]
        need(i.size == j.size and i.mnemonic == j.mnemonic, "opcode")
        if i.mnemonic.startswith("j"):
            u, v = i.operands[0].imm, j.operands[0].imm
            need(u in pairs and pairs[u] == v and i.imm_size == j.imm_size and
                 i.bytes[:-i.imm_size] == j.bytes[:-j.imm_size], "branch")
            if i.mnemonic != "jmp":
                need(pairs[pc+i.size] == j.address+j.size, "fallthrough")
            edges.append((hex(pc), hex(u), hex(MOVE+j.address), hex(MOVE+v)))
        elif pc == 0x46c:
            need((i.op_str, j.op_str) == ("r15, rdx", "r12, rdx"), "price save")
        else:
            need(i.bytes == j.bytes, "raw")
    if verbose:
        print("paired instructions", len(starts), "direct branches", len(edges))
        for edge in edges:
            print("edge", *edge)
        for a, b, c in RUNS:
            left, right = code[a:b], raw[c:c+b-a]
            diff = [hex(a+k) for k, (v, w) in enumerate(zip(left, right, strict=True)) if v != w]
            print(hex(a), hex(MOVE+c), "raw", len(left)-len(diff), "/", len(left),
                  left.hex(), right.hex(), "diff", diff)
        print("unpaired post-close", code[0x5bd:0x5d8].hex(), "target", raw[0x8c2:0x8c7].hex())


def build(root, args, t, node, raw, dyn):
    result = d.build(root, args, [CSE], mark_weight=placed.WEIGHT, source=source)
    rows, _ = reader.bind_archive(root/"libside.a")
    row = rows[MOVE]
    sym, code, fields, frame, _ = row
    need(result == rows[A][1:4] and result[0] == (P/"qualified.bin").read_bytes() and
         result[1][5]["symbol"] == sym, "caller and callee")
    with redirect_stdout(StringIO()):
        placed.compare(t, node, *result)
        joined.compare(t, node, rows[A][-1], {a: rows[a][:3] for a in (joined.OUT, joined.IO, joined.INNER)})
    native = node.frame(MOVE)
    need((len(code), len(raw), len(decode(code)), len(decode(raw)), len(fields)) ==
         (3344, 3317, 811, 804, 58), "extents")
    need({k for k in frame if k != "start" and frame[k] != native[k]} == {"range", "cfa"}, "frame")
    need(not any(a <= r["offset"] < b for a,b,_ in RUNS for r in fields), "no relocations in runs")
    print("caller", elf.sha(result[0]), "release", elf.sha(rows[joined.OUT][1]))
    print("FDE", hex(native["fde"]), hex(MOVE), hex(MOVE+len(raw)), "CIE", frame["cie"].hex())
    for label, body, unwind in [("object", code, frame), ("target", raw, native)]:
        print(label, len(body), elf.sha(body), "CFA", unwind["cfa"].hex(), "LSDA", unwind["lsda"])
        print(label, body.hex())
    compare(code, raw, True)
    legs.block(decode(code), 0xae, 0xb4, "js 0xceb")
    legs.block(decode(raw), 0xae, 0xb4, "js 0xcd0")
    legs.panics(row, raw, t, dyn, share_credit=True, offsets=(0x598, 0xceb))
    return result, row[:4]


def main():
    t, node = elf.Target(), uw.load_target()
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    raw = t.read(MOVE, t.fde_extent(MOVE))
    print("RE-007 #3916 #115", elf.TARGET_SHA256, hex(MOVE))
    print(*credit.link.LIB, "-Cllvm-args=-likely-branch-weight=4", "--remap-path-prefix=<dir>=netting")
    print(*credit.link.SIDE, CSE)
    args = events.deps()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        one = build(Path(tmp)/"first", args, t, node, raw, dyn)
        with redirect_stdout(StringIO()):
            two = build(Path(tmp)/"repeat", args, t, node, raw, dyn)
        need(one == two, "two archives")
    code = one[1][1]
    for pc in (0x69, 0x424, 0x42d, 0x8d4, 0x8dd, 0x8e3, 0x435, 0x43f, 0x45d, 0x46b, 0x51c):
        j = decode(raw)[pc]
        bad = bytearray(raw)
        bad[pc+j.size-j.imm_size] ^= 1
        try:
            compare(code, bad)
        except ValueError:
            continue
        raise ValueError(("accepted changed branch", pc))
    print("two builds, 11 changed branch destinations rejected, full extent mismatch")


if __name__ == "__main__":
    main()
