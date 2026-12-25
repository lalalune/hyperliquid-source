"""Recheck successor traversal and the same-table first-key control."""
from hashlib import sha256
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
INDEX = "src/node115-db/src/block_reader/block_contents/index.rs"
ROOTS = {0x60f6730: "IndexValueEE4NextEv", 0x60f65d0: "IndexBlockIter8NextImplEv"}
SPANS = (
    (0x610a9f8, 0x610aa1f), (0x610abcc, 0x610abea), (0x610ac38, 0x610ac47),
    (0x610af9a, 0x610afa4), (0x610b0cf, 0x610b113), (0x610b119, 0x610b141),
    (0x610b1cf, 0x610b1cf), (0x610b5d8, 0x610b616), (0x610b9e0, 0x610b9e2),
    (0x610a635, 0x610a67a), (0x610b98c, 0x610b997),
    (0x60f6730, 0x60f675f), (0x60f65d0, 0x60f65d4),
)


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(buf):
    return sha256(buf).hexdigest()


def change(buf, patch, reverse=False):
    """Apply only checked unified-diff lines, in memory, with no path access."""
    lines = buf.splitlines(keepends=True)
    source = 2 if reverse else 0
    edits = (HERE / patch).read_bytes().splitlines(keepends=True)[2:]
    pos = 0
    while pos < len(edits):
        header = re.fullmatch(rb"@@ -(\d+),(\d+) \+(\d+),(\d+) @@\n", edits[pos])
        need(header, patch)
        nums = list(map(int, header.groups()))
        pos += 1
        old, new = [], []
        while pos < len(edits) and not edits[pos].startswith(b"@@"):
            marker = edits[pos][:1]
            need(marker in (b" ", b"-", b"+"), patch)
            if marker != b"+":
                old.append(edits[pos][1:])
            if marker != b"-":
                new.append(edits[pos][1:])
            pos += 1
        need(len(old) == nums[1] and len(new) == nums[3], patch)
        if reverse:
            old, new = new, old
        # Hunk positions after applying earlier hunks are in the result file.
        first = nums[2-source] - 1
        need(lines[first:first+len(old)] == old, patch)
        lines[first:first+len(old)] = new
    return b"".join(lines)


def evidence(elf, bodies, fields, insns):
    # Get's same-method fast path compares Next against a relocated GOT slot
    # before calling NextImpl. The fallback calls the originally loaded method.
    k, sym, got = fields[0x610b0dc]
    need(k == 42 and sym == bodies[0x60f6730]["name"] and got == 0x64edd58, "Next GOT")
    raw, _ = insns[0x610b0d9]
    need(0x610b0e0 + struct.unpack("<i", raw[-4:])[0] == got, "Next cmp")
    rendered = {pc: op for pc, (_, op) in insns.items()}
    required = {
        0x610b0d5: "mov rdx, qword ptr [rax + 0x38]",
        0x610b0e0: "jne 0x610b9e0", 0x610b0e6: "call qword ptr [rax + 0xe8]",
        0x610b9e0: "call rdx", 0x610b9e2: "jmp 0x610a635",
        0x610b130: "jne 0x610b5d8", 0x610b141: "je 0x610b5d8",
        0x610b600: "je 0x610a649", 0x610b616: "jmp 0x610a657",
        0x610a664: "call qword ptr [rax + 0x60]", 0x610a67a: "je 0x610b8e0",
        0x610b991: "jns 0x610a680", 0x610b997: "jmp 0x610b7ad",
    }
    for pc, wanted in required.items():
        need(rendered[pc] == wanted, hex(pc))
    for addr, target in ((got, 0x60f6730), (0x64d41b0+0x38, 0x60f6730),
                         (0x64d41b0+0xe8, 0x60f65d0)):
        need(elf.slots[addr] == hex(target) and elf.slots.get(addr+8) != hex(target), hex(addr))
    for pc, opcode in ((0x60f65d4, 0xe9), (0x60f675f, 0xe8)):
        k, sym, dest = fields[pc+1]
        need(k == 4 and sym == bodies[0x60f5f30]["name"] and dest == 0x60f5f30, hex(pc))
        raw, _ = insns[pc]
        need(raw == bytes([opcode])+struct.pack("<i", dest-pc-5), hex(pc))
        need(raw != bytes([opcode])+struct.pack("<i", (dest-pc-5)^1), "wrong displacement")
    sections = []
    for a, b in SPANS:
        need(a in insns and b in insns, hex(a))
        rows = []
        while a <= b:
            raw, op = insns[a]
            rows.append(f"{a:x} {op}")
            a += len(raw)
        sections.append(rows)
    return dict(bodies={hex(a): bodies[a] for a in ROOTS}, got=hex(got),
                slots={hex(a): elf.slots[a] for a in (0x64d41e8,0x64d4298)},
                excerpts=sections)


def observations(root, prior):
    current = (root / INDEX).read_bytes()
    original = change(current, "visitor.patch", True)
    need(change(original, "visitor.patch") == current and digest(original) == prior[INDEX],
         "prior Rust source")
    rust = (HERE / "visits.log").read_text()
    old = (HERE / "rust.log").read_text()
    need(rust.startswith(old.replace(prior[INDEX], digest(current))), "original six tests")
    need("test result: ok. 3 passed; 0 failed" in rust and
         "415 queries, 471 visits, 105 hits, 120 exhausted, 20 first gaps, 24 successor gaps" in rust,
         "successor tests")
    sources = {}
    for name in ("visitor.patch", "visits.rs", "visits.sh", "skip.txt", "skip.patch", "skip.sh"):
        h = digest((HERE/name).read_bytes())
        sources[name] = h
        need(h + "  " + name in rust + (HERE / "skip.log").read_text(), name)
    need(prior[INDEX] + "  original.rs" in rust and "original rust.log reproduced" in rust,
         "baseline source")
    control = (HERE / "skip.log").read_text()
    probe = change((HERE/"reference.cc").read_bytes(), "skip.patch")
    need(digest(probe) + "  reference.cc" in control, "skip control")
    for name in ("fixtures.txt", "entries.txt", "sequences.txt"):
        need(prior[name] + "  " + name in control and "identical " + name in control, name)
    for name, h in prior.items():
        if name.endswith(".a"):
            need(h + "  " + name in control, name)
    before = {}
    visits = {}
    for line in (HERE / "lookups.txt").read_text().splitlines():
        q = line.split()
        count = 0 if q[7] == "-" else len(q[7].split(","))
        visits[count] = visits.get(count, 0) + 1
        if q[1] in ("first", "firstfull"):
            before[tuple(q[1:4])] = ([] if count == 0 else q[7].split(","), q[6])
    need(visits == {0:40, 1:279, 2:96} and len(before) == 80, "read totals")
    rows = {"first": [0,0,0], "firstfull": [0,0,0]}
    for line in (HERE / "skip.txt").read_text().splitlines():
        op, name, user, snapshot, raw = line.split()
        reads, result = before.pop((name, user, snapshot))
        extra = [] if raw == "-" else raw.split(",")
        need(op == "skip" and extra[:len(reads)] == reads, "successor order")
        if reads == extra:
            rows[name][2] += 1
        else:
            need(result == "-" and len(extra) == len(reads)+1 and len(reads) <= 1, "extra miss")
            rows[name][len(reads)] += 1
    need(not before and list(rows.values()) == [[10,12,18]] * 2, "first-key controls")
    return dict(index=digest(current), initial_index=digest(original), inputs=sources,
                unguarded_probe=digest(probe), reads={str(k):v for k,v in visits.items()},
                first_successor_unchanged=rows)
