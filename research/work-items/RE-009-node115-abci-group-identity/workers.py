"""Static proof of the two slow worker loops and the status cleanup tables."""
from check_groups import HERE, Target, argparse, json, operands, require, sha, struct

# Offsets from the first worker are used for both whole FDEs.
BASE = 0x5b3c230
WORKERS = [(BASE, 0x5921e20), (0x5b35f80, 0x5921480)]


def worker(t, start, check, body):
    instructions = t.disassemble(start, body)
    require(len(body) == 2552 and len(instructions) == 481, "worker extent")
    delta = start - BASE
    indexed = {i.address - delta: i for i in instructions}
    observed = []
    for address, expected in (
        (0x5b3c285, "mov r9, qword ptr [r15 + 0x20]"),
        (0x5b3c29c, "imul rsi, r11, 0x168"),
        (0x5b3c2a6, "imul rdi, rdx, 0x70"),
        (0x5b3c3a9, "lea r12, [r8 + 0x22]"),
        (0x5b3c3e1, "lea rdx, [rbx + 0x168]"),
        (0x5b3c3f5, "lea r13, [rbp + 0x70]"),
        (0x5b3c3f9, "movzx r15d, word ptr [rbp]"),
        (0x5b3c3fe, "cmp r15d, 0x1a3"),
        (0x5b3c405, f"je {0x5b3c6fa+delta:#x}"),
        (0x5b3c40f, "add rax, r9"),
        (0x5b3c449, "mov qword ptr [rsp + 0x1c0], rax"),
        (0x5b3c46a, "movzx eax, r15w"),
        (0x5b3c46e, "cmp eax, 0x1a2"),
        (0x5b3c473, f"jne {0x5b3c530+delta:#x}"),
        (0x5b3c48d, "mov rsi, rbx"),
        (0x5b3c490, f"call {check:#x}"),
        (0x5b3c495, "movzx r15d, word ptr [rsp + 0x1e0]"),
        (0x5b3c4e4, "cmp r15d, 0x1a3"),
        (0x5b3c51a, f"jne {0x5b3c5c5+delta:#x}"),
        (0x5b3c520, f"jmp {0x5b3c6fa+delta:#x}"),
        (0x5b3c530, "lea rax, [rbp + 2]"),
        (0x5b3c5cd, "mov rax, qword ptr [rsp + 0x1c0]"),
        (0x5b3c63b, "mov qword ptr [r12 - 0x22], rbx"),
        (0x5b3c640, "mov qword ptr [r12 - 0x12], rax"),
        (0x5b3c645, "mov word ptr [r12 - 2], r15w"),
        (0x5b3c69b, "add r12, 0x90"),
        (0x5b3c6ab, f"jne {0x5b3c3d0+delta:#x}"),
        (0x5b3c6fe, f"jmp {0x5b3c9a0+delta:#x}"),
        (0x5b3ca0d, "cmp word ptr [r13], 0x1a2"),
        (0x5b3ca19, "call 0x5b1b250"),
    ):
        i = indexed[address]
        actual = i.mnemonic + " " + i.op_str
        require(actual == expected, f"changed worker instruction {i.address:#x}: {actual}")
        observed.append([hex(i.address), i.bytes.hex(), actual])
    require(not any(i.mnemonic in ("call", "jmp") for a, i in indexed.items()
                    if 0x5b3c530 <= a < 0x5b3c5c5), "prior error path")
    fields = operands(instructions, start, start + len(body))
    return dict(start=start, end=start+len(body), fde=t.fdes[start]["fde"],
                sha256=sha(body), instructions=observed, check_sha256=sha(t.body(check)),
                external_fields={off: dest for off, (_, dest) in fields.items()})


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("accepted a changed instruction or table entry")


def compare_workers(t):
    records, bodies = [], []
    for start, check in WORKERS:
        b = t.body(start)
        records.append(worker(t, start, check, b))
        bodies.append(b)
        for offset in (0x5b3c46e-BASE+1, 0x5b3c69b-BASE+3, 0x5b3c640-BASE+4):
            altered = bytearray(b)
            altered[offset] ^= 1
            reject(worker, t, start, check, bytes(altered))
    fields, other = [r["external_fields"] for r in records]
    require(fields.keys() == other.keys(), "worker external operands")
    diff = [i for i, (a, b) in enumerate(zip(*bodies, strict=True)) if a != b]
    require(set(diff) <= {i+j for i in fields for j in range(4)}, "worker non-PC difference")
    return dict(workers=records, raw_difference_offsets=diff)


# Each list is ordered by the *destination block*, not by a guessed Rust variant.
# The 479-byte copy uses different offsets for the same dispatch partition.
TAGS = ((0x3d, 0xc8), (0x3e, 0x52, 0x68, 0x86, 0x87, 0xbd, 0xc7, 0xf0, 0x107, 0x109),
        (0x7e, 0x89), (0xc0,), (0xc1,), (0xc2,), (0xd7, 0xd8), (0x105,))
OFFSETS = {
    479: (0xc6, 0xd4, 0x2c, 0xf0, 0x129, 0x15c, 0x11a, 0x61, 0x154, 0x10a, 0x185),
    488: (0xc6, 0xda, 0x2c, 0x163, 0xfa, 0x13a, 0x18d, 0x61, 0x19f, 0x17d, 0x1a7),
}


def table(data, base, count, first, start, expected, default, blocks):
    require(len(data) == 4*count, "truncated table")
    groups = {}
    for tag, (delta,) in enumerate(struct.iter_unpack("<i", data), first):
        target = base + delta
        require(target in blocks and target == start + expected.get(tag, default), "wrong target")
        groups.setdefault(hex(target), []).append(hex(tag))
    return dict(base=base, sha256=sha(data), destinations=groups)


def dispatch(t, start):
    b = t.body(start)
    offsets = OFFSETS[len(b)]
    ins = t.disassemble(start, b)
    blocks = {i.address for i in ins}
    branches = {a.address: a.mnemonic+" "+a.op_str for a in ins}
    expected = {tag: offsets[i] for i, tags in enumerate(TAGS) for tag in tags}
    nested = {0: offsets[9], 1: offsets[9], 5: offsets[6], 6: offsets[6]}
    # Check the direct comparisons after the two top-level table ranges.
    for pos, text in {
        4: "movzx eax, word ptr [rdi]", 7: "cmp eax, 0xef", 0x11: "cmp eax, 0x9b",
        0x3c: "cmp eax, 0x15f", 0x48: "cmp eax, 0x19", 0x96: "cmp eax, 0x17c",
        0x9d: "cmp eax, 0x160", 0xa2: f"je {start+offsets[10]:#x}",
        0xa8: "cmp eax, 0x16f", 0xad: f"je {start+offsets[1]:#x}",
        0xb4: "cmp eax, 0x17d", 0xb9: f"je {start+offsets[1]:#x}",
        0xbb: "cmp eax, 0x188", 0xc0: f"jne {start+offsets[8]:#x}",
        offsets[0]: "mov rsi, qword ptr [rdi + 8]",
        offsets[3]: "movzx eax, byte ptr [rdi + 8]",
        offsets[3]+4: "cmp rax, 6",
        offsets[10]: "add rdi, 0x10",
    }.items():
        require(branches[start+pos] == text, hex(start+pos))
    fields = operands(ins, start, start+len(b))
    tables = []
    for base, (count, first, rules) in zip((a for i,a in fields.values() if i.mnemonic=="lea"),
            [(156,0x3d,expected), (26,0xf0,expected), (7,0,nested)], strict=True):
        data = t.read(base, count*4)
        args = (base, count, first, start, rules, offsets[8], blocks)
        tables.append(table(data, *args))
        reject(table, data[:-1], *args)
        reject(table, bytes([data[0]^1])+data[1:], *args)
    return dict(start=start, end=start+len(b), fde=t.fdes[start]["fde"], sha256=sha(b),
                tables=tables, direct={hex(k):hex(start+offsets[v]) for k,v in
                                      [(0x160,10),(0x16f,1),(0x17d,1),(0x188,0)]})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    target = Target()
    result = dict(target_sha256=sha(target.data), **compare_workers(target),
                  dispatch=[dispatch(target, a) for a in (0x5b1b250, 0x29ec3c0, 0x2308120)])
    path = HERE / "workers.json"
    data = (json.dumps(result, indent=2)+"\n").encode()
    if parser.parse_args().write:
        path.write_bytes(data)
    require(path.read_bytes()==data, "worker evidence")
    print("Two 2552-byte workers, differing offsets", len(result["raw_difference_offsets"]))
    print("Three dispatchers, 567 signed table entries, 12 direct cases, 24 negative controls")
    print(sha(data), path.name)
