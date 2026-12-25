"""Compare all six pretty key sites, reserve joins and common panic edge."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, SHA, VA, NAMES, arms, bindings, caller, decode, digest, epoch, trace

if not __debug__:
    raise RuntimeError("assertions required")

# Offsets relative to the writer FDE. The two registers hold Serializer and Vec.
SITES = [
    ("asset", 105, 1752, "rbx", "r14"),
    ("isBuy", 258, 1825, "rbx", "r14"),
    ("sz", 428, 1858, "rbx", "r14"),
    ("reduceOnly", 588, 1972, "rbx", "r14"),
    ("retracement", 758, 2005, "r14", "r15"),
    ("activationPx", 1472, 2038, "r15", "r14"),
]
BLOCKS = [(1727, 25)] + [(p, n) for _, a, b, _, _ in SITES for p, n in [(a, 76), (b, 33)]]


def verify(body, base, refs, verbose):
    ins = {i.address: i for i in decode(body)}
    fields = {row["offset"]: row for row in refs}

    def block(p, size, ops):
        end = p+size
        for op in ops:
            i = ins[p]
            p += i.size
            text = i.mnemonic+" "+i.op_str
            if verbose:
                print(hex(base+i.address), i.address, i.bytes.hex(), text)
            if isinstance(op, str):
                assert op == text, (op, text)
            else:
                prefix, key, value = op
                assert text.startswith(prefix)
                field = fields[p-4]
                assert field[key] == value
                if verbose:
                    print(field)
        assert p == end

    block(1727, 25, [
        ("lea rdi, [rip", "literal", "internal error: entered unreachable code"),
        ("lea rdx, [rip", "column", 42),
        "mov esi, 0x28", ("call qword ptr [rip", "helper", "panic")])
    for name, a, b, ser, vec in SITES:
        block(a, 76, [
            ("lea rsi, [rip", "literal", name), "mov rdi, rsp",
            "mov edx, "+(hex(len(name)) if len(name) > 9 else str(len(name))),
            ("call 0x", "helper", "serialize_key"), "cmp byte ptr [rsp], 1", "je 0x6bf",
            f"mov {ser}, qword ptr [rsp + 8]", f"mov {vec}, qword ptr [{ser}]",
            f"mov rax, qword ptr [{vec}]", f"mov rsi, qword ptr [{vec} + 0x10]",
            "sub rax, rsi", "cmp rax, 1", f"jbe {b:#x}",
            f"mov rax, qword ptr [{vec} + 8]", "mov word ptr [rax + rsi], 0x203a",
            "add rsi, 2", f"mov qword ptr [{vec} + 0x10], rsi"])
        block(b, 33, [
            "mov edx, 2", "mov ecx, 1", "mov r8d, 1", f"mov rdi, {vec}",
            ("call 0x", "helper", "do_reserve_and_handle"),
            f"mov rsi, qword ptr [{vec} + 0x10]", f"jmp {a+58:#x}"])


def place(obj, base, refs, rel):
    # Re-evaluate only the selected ELF disp32 references. Branches stay raw.
    dest = {row["offset"]: int(row["destination"], 16) for row in refs}
    placed = bytearray(obj)
    used = set()
    for row in rel:
        j = row["offset"]
        if any(p <= j and j+4 <= p+n for p, n in BLOCKS):
            assert j not in used and row["kind"] in (2, 4, 9)
            assert row["width"] == 4 and row["addend"] == -4
            used.add(j)
            d = dest[j]+row["addend"]-(base+j)
            placed[j:j+4] = d.to_bytes(4, "little", signed=True)
    assert len(used) == 21
    return bytes(placed)


def equal(a, b):
    return all(a[p:p+n] == b[p:p+n] for p, n in BLOCKS)


node = Image(Path("artifacts/node/115/hl-node"), SHA)
target = node.body(VA)
print(SHA, node.frames[VA], digest(target), caller(node, VA, True))
assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
for index, folder in enumerate(sys.argv[1:]):
    im, base, symbol, obj, rel = epoch.candidate(Path(folder)/"ordinary", NAMES[0])
    body = im.body(base)
    assert arms.compare(obj, body, rel)["relocation_qualified"]
    info = trace(target, body)
    left = bindings(node, VA, rel, True)
    right = bindings(im, base, rel, False, left)
    print(symbol, im.frames[base], digest(body), digest(obj), len(info["branches"]), len(rel))
    if index:
        assert previous == (obj, body, rel)
    previous = obj, body, rel
    for data, addr, rows in [(target, VA, left), (body, base, right)]:
        verify(data, addr, rows, not index)
        placed = place(obj, addr, rows, rel)
        assert equal(data, placed)
        # Flip every bit, including branches, literals and call displacements.
        bad = bytearray(data)
        count = 0
        for p, n in BLOCKS:
            for j in range(p, p+n):
                for bit in range(8):
                    bad[j] ^= 1 << bit
                    assert not equal(bad, placed)
                    bad[j] ^= 1 << bit
                    count += 1
        print("single-bit controls rejected", count, hex(addr))
    total = raw = 0
    for p, n in BLOCKS:
        diff = [j for j in range(p, p+n) if target[j] != body[j]]
        print(p, n, "raw", n-len(diff), "differences", diff)
        raw += n-len(diff)
        total += n
    print("raw", raw, "placed", total, "of", total)
print("PASS")
