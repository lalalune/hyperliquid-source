# SPDX-License-Identifier: MIT
"""RE-012 #3927. Check the blocking receive and parker on Linux x86-64 node #115."""
import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import runpy
import struct
import tempfile

import capstone


MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
C = runpy.run_path(str(HERE / "compiler.py"))
U = C["U"]
V = runpy.run_path(str(HERE.parent / "RE-012-i3927-connection-admission/verify.py"))
Trace = V["DISPATCH"]["Trace"]
P = runpy.run_path(str(HERE / "paths.py"))
Program, START, CLOSED, EMPTY = (P[k] for k in ("Program", "START", "CLOSED", "EMPTY"))
require = U.require
COND, LOCK, SYSCALL = 0x5bb4670, 0x5bb59d0, 0x64e06b8


def check_wait(t, imports):
    """Bind the caller arguments, sentinel branches and both possible timeout pointers."""
    require(imports[SYSCALL] == "syscall", "syscall GLOB_DAT")
    t.at(START, 0x716, "mov ecx, 0x3b9aca00", "call qword [0x64e73b8]")
    t.at(START, 0x7db, "mov edx, 0x3b9aca00", "call qword [0x64e01f8]")
    t.at(COND, 0x11, "mov ebx, ecx")
    t.at(COND, 0x46, "mov dword [rsp+0x14], ebx")
    t.at(COND, 0x130, "mov ebp, dword [rsp+0x14]", "je 0x17d")
    t.at(COND, 0x179, "mov ebp, dword [rsp+0x14]", "cmp ebp, 0x3b9aca00", "setne byte [r15+0x24]")
    t.at(COND, 0x1f2, "lea r13, [r15+0x20]", "mov eax, dword [r13]", "cmp ebp, 0x3b9aca00",
         "jne 0x246", "test eax, eax", "je 0x48f", "mov rbx, qword [0x64e06b8]")
    t.at(COND, 0x239, "mov eax, dword [r13]", "test eax, eax", "jne 0x220", "jmp 0x48f")
    t.at(COND, 0x246, "test eax, eax", "je 0x48f", "lea r14, [rsp+0x98]",
         "mov r12, qword [0x64e06b8]", "jmp 0x2a4")
    t.at(COND, 0x2a4, "mov edi, 1", "call 0x5c842e0")
    t.at(COND, 0x2f9, "call 0x5c84210", "cmp byte [rsp+0x28], 0", "je 0x260")
    t.at(LOCK, 0x11, "mov ebp, edx")
    t.at(LOCK, 0x4b, "mov dword [rsp+4], ebp", "cmp ebp, 0x3b9aca00", "setne byte [rsp+3]")
    t.at(LOCK, 0x24b, "mov r14, qword [0x64e06b8]")
    for off in (0x27a, 0x37e):
        t.at(LOCK, off, "lea rbx, [rbp+0x20]", "mov eax, dword [rbx]",
             "cmp dword [rsp+4], 0x3b9aca00", "jne 0x3da")
    t.at(LOCK, 0x38e, "jmp 0x290")
    t.at(LOCK, 0x290, "test eax, eax", "je 0x2b4")
    t.at(LOCK, 0x2ae, "mov eax, dword [rbx]", "test eax, eax", "jne 0x294")
    t.at(LOCK, 0x3da, "test eax, eax", "je 0x2b4", "mov edi, 1", "call 0x5c842e0")
    t.at(LOCK, 0x432, "call 0x5c84210", "cmp byte [rsp+0x28], 0",
         "mov r9, qword [0x64e06b8]", "je 0x3a0")
    for va, off, word, timeout, call in (
            (COND, 0x220, "r13", "xor r8d, r8d", "rbx"),
            (COND, 0x27c, "r13", "lea r8, [rsp+0x30]", "r12"),
            (LOCK, 0x294, "rbx", "xor r8d, r8d", "r14"),
            (LOCK, 0x3bc, "rbx", "lea r8, [rsp+0x30]", "r9")):
        t.at(va, off, "mov edi, 0xca", "mov rsi, " + word, "mov edx, 0x80", "mov ecx, 1",
             timeout, "xor eax, eax", "call " + call)


def exercise(program, sites):
    labels = Counter()
    tags = (CLOSED, EMPTY, 0, 1, 17, CLOSED-1)
    words = (0, 1, 2, 3, 4, 5, 2**64-2, 2**64-1)
    for first in tags:
        for second, closed, word in product(tags if first == EMPTY else (EMPTY,), (0, 1), words):
            events = ["pop"]
            if first == EMPTY:
                events += ["register", "retry"]
            tag = second if first == EMPTY else first
            balance = word
            if tag == CLOSED or (tag == EMPTY and closed and word < 2):
                status = "closed"
            elif tag == EMPTY:
                status = "park"
            else:
                balance = (word-2) % (1 << 64)
                status = "abort" if word < 2 else "block"
            if status in ("block", "closed"):
                events.append("drop")
            actual = program.receive(first, second, closed, word)
            require(actual == (events, status, balance, 8 if status == "block" else 9),
                    f"receive {first, second, closed, word} -> {actual}")
            labels[status] += 1
    for guard in (0, 1, 3):
        lock = ["lock"] if guard else []
        for state in (1, 2, 3):
            expected = ([], "retry", 0, guard) if state == 2 else (lock, "panic", state, 1)
            require(program.park(state, guard, False, 0, False) == expected, "park state")
            labels["preposted" if state == 2 else "invalid"] += 1
        require(program.park(0, guard, True, 0, False) == (lock, "retry", 0, 0), "arm race")
        labels["arm_race"] += 1
        for spurious, contested in product((0, 1, 3), (False, True)):
            events = lock + ["wait"] * (1+spurious) + (["unlock"] if contested else [])
            require(program.park(0, guard, False, spurious, contested) ==
                    (events, "retry", 0, 0), "wait events")
            labels["wait"] += 1
    handlers = {}
    for name, row in P["CALLS"].items():
        pc = row[program.rust]
        end = pc + program.ops[pc].size
        (pad, action), = [(pad, action) for start, length, pad, action in sites
                          if start <= pc and end <= start + length]
        require(pad in program.ops and action == 0, "cleanup pad")
        handlers[name] = hex(pad)
        for budget, guard in product((0, 2), (1, 3)):
            events = []
            if name in ("pop", "register", "retry"):
                events = ["restore"] + (["reset"] if budget != 2 else [])
            if name == "wait" and guard == 3:
                events.append("release")
            if name != "drop":
                events.append("discard")
            require(program.cleanup(pad, budget, guard) == (events, 0 if name == "wait" else guard),
                    f"{name} landing pad")
            labels["unwind"] += 1
    spans = []
    for pc in sorted(program.seen):
        if not spans or spans[-1][1] != pc:
            spans.append([pc, pc])
        spans[-1][1] += program.ops[pc].size
    return dict(cases=dict(labels), handlers=handlers, lsda_sites=len(sites), instructions=len(program.seen), spans=spans,
                bytes=sum(b-a for a, b in spans))


def compare(image, builds):
    trace = Trace(image)
    slots = {0x64b8a00: 0x5a579d0, 0x64b8a18: START, 0x64e0518: 0x5ce91b0,
             0x64e73b8: COND, 0x64e01f8: LOCK, 0x64e0f38: 0x5bb5650,
             0x64e0528: 0x5cf2ff0, 0x64e13b0: 0x5cf3190}
    for slot, dest in slots.items():
        trace.slot(slot, dest)
    require(struct.unpack_from("<QQ", image.data, image._offset(".data.rel.ro", 0x64b8a08))
            == (184, 8), "closure size and alignment")
    check_wait(trace, V["imports"](image))
    raw = image.body(START, image.fdes[START]["end"] - START)
    require(len(raw) == 3935, "driver size")
    native = exercise(Program(raw), image.frame(START)["sites"])
    table = bytes.fromhex(builds["tuned"]["unwind"]["lsda"])
    sites = U.parse_lsda(table, 0, len(table), lambda *_: None)["sites"]
    rust = exercise(Program(bytes.fromhex(builds["tuned"]["body"]), builds["tuned"]), sites)
    require(native["cases"] == rust["cases"], "path totals")
    comparisons = {}
    for name in ("base", "tuned"):
        body = bytes.fromhex(builds[name]["body"])
        ops = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(body, 0))
        require(sum(op.size for op in ops) == len(body), "probe extent")
        comparisons[name] = dict(size=len(body), instructions=len(ops),
                                 fields=len(builds[name]["fields"]), sha256=hashlib.sha256(body).hexdigest(),
                                 raw_equal_positions=sum(a == b for a, b in zip(body, raw)),
                                 first_difference=next(i for i, (a, b) in enumerate(zip(body, raw)) if a != b))
    return dict(target_sha256=U.SHA256, frames=trace.frames, rustflags=C["W"]["RUSTFLAGS"],
                slots={hex(s): hex(a) for s, a in slots.items()}, syscall=hex(SYSCALL),
                comparisons=comparisons, native=native, tuned=rust,
                wait_instructions={hex(pc): [b, text] for pc, (_, b, text) in sorted(trace.used.items())})


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    builds = json.loads((HERE / "compiler.json").read_bytes())
    if args.rebuild:
        with tempfile.TemporaryDirectory(dir=HERE.parents[2] / "work") as tmp:
            require(C["rebuild"](Path(tmp)) == builds, "compiler records differ")
        print("Both offline Rust objects reproduced")
    result = compare(U.load_target(), builds)
    data = json.dumps(result, sort_keys=True, indent=2) + "\n"
    out = HERE / "records.json"
    if args.write:
        out.write_text(data)
    require(out.read_text() == data, "comparison records differ")
    print("Driver #115", result["frames"][hex(START)], result["comparisons"])
    print("Checked on both sides", result["native"]["cases"])
    print("Untimed futex waits confirmed. Full driver remains unmatched.")


if __name__ == "__main__":
    main()
