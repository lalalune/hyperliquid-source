#!/usr/bin/env python3
"""What #115 puts in a Bridge2 state for members that the file does not have, and who gets a pointer to Bridge2.

The node is read and interpreted as data, never run. `--write` makes the two tables again.
"""
import argparse
import importlib.util
import re
import struct
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
CODEC = HERE.parent / "RE-009-node115-abci-bridge-checkpoint"
spec = importlib.util.spec_from_file_location("codec", CODEC / "verify.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
v, H, s, require = c.v, c.H, c.s, c.require
import capstone  # noqa: E402

NAMES = [line.split("\t")[1] for line in (CODEC / "members.tsv").read_text().splitlines()[1:]]
DEFAULTED = {"dvp": "90", "dvpd": "cb4024000000000000", "dvs": "90", "lfd": "c0", "last_pruned_deposit_block_number": "00", "oaw": "c2"}
TEXTS = [NAMES[k] for k in (0, 6, 7, 9, 10)]
WRITERS = (0x291E600, 0x291EA40, 0x44D2370, 0x44D27A0, 0x5AFB5A0, 0x5AFB950)


def record(fields):
    return bytes([0x80 | len(fields)]) + b"".join(s(name) + value for name, value in fields.items())


def split(out):
    """The 15 values of the named output, by the place of the keys."""
    at, starts = 1, []
    for name in NAMES:
        key = out.index(s(name), at)
        starts.append((name, key, key + len(s(name))))
        at = key + len(s(name))
    ends = [key for _, key, _ in starts[1:]] + [len(out)]
    return {name: out[begin:end] for (name, _, begin), end in zip(starts, ends)}


def absent(im):
    v.trackers._psllq(im)
    v.thread_state(im)
    v.emulate.READERS[8] = c.READER
    reader = v.maps.Reader(im)
    fields = dict(zip(NAMES, c.populated()))
    full = split(c.emit(reader, record(fields)))
    rows = ["absent\tresult\tvalue"]
    for name in NAMES:
        raw = record({k: x for k, x in fields.items() if k != name})
        got = c.read(reader, raw)
        if name in DEFAULTED:
            out = split(c.emit(reader, raw))
            require(out[name].hex() == DEFAULTED[name] != full[name].hex(), "default of " + name)
            require(all(out[k] == full[k] for k in NAMES if k != name), "another member changed")
            rows.append(f"{name}\taccepted\t{out[name].hex()}")
        else:
            require(got.status == "returned" and got.error[0] == 6, name)
            rows.append(f"{name}\terror-6\t-")
    # A tracker without one of its members, and the header of the deposit tracker without q or i.
    head = {"q": H("cb3ff0000000000000"), "i": H("cb3fd0000000000000")}
    trackers = {0: record(head), 6: c.EMPTY, 7: c.EMPTY, 9: c.EMPTY, 10: c.EMPTY}
    for k, hsc in trackers.items():
        whole = {"name": s("D"), "hsc": hsc, "i": c.EMPTY}
        cases = [(m, {n: x for n, x in whole.items() if n != m}) for m in whole]
        if k == 0:
            cases += [("hsc." + m, whole | {"hsc": record({n: x for n, x in head.items() if n != m})}) for m in head]
        c.emit(reader, record(fields | {NAMES[k]: record(whole)}))
        for member, value in cases:
            got = c.read(reader, record(fields | {NAMES[k]: record(value)}))
            require(got.status == "returned" and got.error[0] == 6, NAMES[k] + "." + member)
            rows.append(f"{NAMES[k]}.{member}\terror-6\t-")
    least = {name: value for name, value in zip(NAMES, c.blank()) if name not in DEFAULTED} | {"bal": H("00")}
    out = c.emit(reader, record(least))
    require({k: x.hex() for k, x in split(out).items() if k in DEFAULTED} == DEFAULTED, "least state")
    rows.append("all six\taccepted\t" + out.hex())
    return rows


class Code:
    def __init__(self, im):
        self.im, self.blob = im, bytes(im.blob)
        text = im.named[".text"]
        self.lo, self.hi = text["offset"], text["offset"] + text["size"]
        self.delta = text["address"] - text["offset"]
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.known = {}
        rela = im.named[".rela.dyn"]
        rows = struct.iter_unpack("<QQq", self.blob[rela["offset"] : rela["offset"] + rela["size"]])
        self.slots = {at: value for at, info, value in rows if info & 0xFFFFFFFF == 8}
        self.symbols = {at for at, info, _ in struct.iter_unpack("<QQq", self.blob[rela["offset"] : rela["offset"] + rela["size"]]) if info & 0xFFFFFFFF == 6}
        self.full = {}
        for r in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
            for name in ("r" + r, "e" + r, r, r[0] + "l" if r[1] == "x" else r + "l"):
                self.full[name] = "r" + r
        for n in range(8, 16):
            for tail in ("", "d", "w", "b"):
                self.full[f"r{n}{tail}"] = f"r{n}"

    def body(self, at):
        if at not in self.known:
            begin, end = self.im.fde(at)
            self.known[at] = begin, end, list(self.md.disasm(self.blob[begin - self.delta : end - self.delta], begin))
        return self.known[at]

    def with_word(self, word):
        """Functions whose bytes hold this 32-bit word right after a lea opcode."""
        found, pattern, at = set(), struct.pack("<I", word), self.lo - 1
        while (at := self.blob.find(pattern, at + 1, self.hi)) != -1:
            if 0x8D in (self.blob[at - 2], self.blob[at - 3]):
                try:
                    found.add(self.im.fde(at + self.delta)[0])
                except (KeyError, ValueError, LookupError):
                    pass
        return found


MEM = re.compile(r"\[(r\w+)(?: ([+-]) (0x\w+|\d+))?\]")
ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")


def displacement(m):
    return int(m[3] or "0", 0) * (-1 if m[2] == "-" else 1)


def walk(code, at, seed):
    """One pass in address order. A register or stack word holds a known offset from Bridge2 or nothing.
    `seed` None starts at each lea of +0xba0 or +0x1710."""
    begin, end, lines = code.body(at)
    live, stack, held, calls, reads = dict(seed or {}), {}, {}, [], []
    for i in lines:
        ops = [o.strip() for o in i.op_str.split(",")]
        m = MEM.search(i.op_str)
        if m and i.mnemonic != "lea" and m[1] in live:
            offset = live[m[1]] + displacement(m)
            if offset in (0, 8, 0x10) and not (i.mnemonic.startswith("mov") and "[" in ops[0]):
                reads.append((offset, i.address))
        if i.mnemonic in ("call", "jmp"):
            target = None
            if i.op_str.startswith("0x"):
                target = int(i.op_str, 16)
            elif q := re.search(r"\[rip ([+-]) (0x\w+)\]", i.op_str):
                slot = i.address + i.size + int(q[1] + q[2], 16)
                target = "libc" if slot in code.symbols else code.slots.get(slot)
            else:
                target = held.get(i.op_str)
            if i.mnemonic == "jmp" and (target is None or target != "libc" and begin <= target < end):
                continue
            if passed := {r: live[r] for r in ARGS if r in live}:
                calls.append((i.address, target, passed))
            if i.mnemonic == "call":
                for r in ("rax", "r10", "r11", *ARGS):
                    live.pop(r, None)
        elif i.mnemonic == "lea" and m:
            d = code.full.get(ops[0])
            if seed is None and displacement(m) in (0xBA0, 0x1710) and m[1] not in ("rsp", "rip"):
                live[d] = 0
            elif m[1] in live:
                live[d] = live[m[1]] + displacement(m)
            else:
                live.pop(d, None)
        elif i.mnemonic == "mov" and ops[0] in code.full:
            q = re.search(r"\[rip ([+-]) (0x\w+)\]", i.op_str)
            held[ops[0]] = "libc" if q and i.address + i.size + int(q[1] + q[2], 16) in code.symbols else None
            value = live.get(ops[1]) if ops[1] in code.full else stack.get(ops[1])
            if value is None:
                live.pop(code.full[ops[0]], None)
            else:
                live[code.full[ops[0]]] = value
        elif i.mnemonic == "mov" and ops[1] in code.full:
            stack[ops[0]] = live.get(ops[1])
        elif i.mnemonic not in ("cmp", "test", "push", "pop") and ops[0] in code.full:
            live.pop(code.full[ops[0]], None)
    return calls, reads


def pointers(code):
    todo, seen, places, other = [], {}, set(), []
    for start in sorted(code.with_word(0xBA0) | code.with_word(0x1710)):
        for at, target, passed in walk(code, start, None)[0]:
            places.add(start)
            todo += [(target, r, at) for r, offset in passed.items() if offset == 0]
    children = defaultdict(set)
    while todo:
        target, register, at = todo.pop()
        if not isinstance(target, int):
            other.append((at, target))
            continue
        if (target, register) in seen:
            continue
        calls, reads = walk(code, target, {register: 0})
        seen[target, register] = reads
        for at, callee, passed in calls:
            children[target].add(callee)
            todo += [(callee, r, at) for r, offset in passed.items() if offset == 0]
    return places, seen, children, other


def texts(code):
    """Functions with an instruction that points at one of the five tracker names."""
    ro = code.im.named[".rodata"]
    found = {}
    data = code.blob[ro["offset"] : ro["offset"] + ro["size"]]
    for name in TEXTS:
        at = -1
        # Also constants that hold only the first 16 bytes, as for a copy or a compare of whole vectors.
        while (at := data.find(name.encode()[:16], at + 1)) != -1:
            found[ro["address"] + at] = name
    import numpy as np

    raw = np.frombuffer(code.blob, dtype=np.uint8, count=code.hi - code.lo, offset=code.lo).astype(np.int64)
    word = raw[:-3] | raw[1:-2] << 8 | raw[2:-1] << 16 | raw[3:] << 24
    word = np.where(word >= 1 << 31, word - (1 << 32), word)
    target = np.arange(len(word)) + code.lo + code.delta + 4 + word
    owners = defaultdict(set)
    for hit in np.nonzero(np.isin(target, np.array(sorted(found))))[0]:
        at = int(hit) + code.lo + code.delta
        try:
            owners[code.im.fde(at)[0]].add(at)
        except (KeyError, ValueError, LookupError):
            continue
    pointed = [slot for slot, value in code.slots.items() if value in found]
    return found, owners, pointed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()

    def save(name, rows):
        content = "\n".join(rows) + "\n"
        if args.write:
            (HERE / name).write_text(content)
        require((HERE / name).read_text() == content, "fixture mismatch " + name)

    im = v.X.load_image(expected=c.SHA256)
    rows = absent(im)
    save("oracle.tsv", rows)
    print(f"{len(rows) - 1} states read: {sum('accepted' in r for r in rows)} accepted, {sum('error' in r for r in rows)} refused")

    code = Code(im)
    places, seen, children, other = pointers(code)
    table = ["function\tbytes\tregister\treads_tag\treads_i\treads_a"]
    for (at, register), reads in sorted(seen.items()):
        begin, end = im.fde(at)
        require(begin == at, "callee entry")
        cells = [",".join(sorted({hex(pc) for offset, pc in reads if offset == want})) or "-" for want in (0, 8, 0x10)]
        table.append("\t".join([hex(at), str(end - begin), register, *cells]))
    save("receivers.tsv", table)
    print(f"{len(places)} functions pass a pointer on; {len(seen)} functions get it; other targets {sorted({str(t) for _, t in other})}")
    for at, target in sorted(other, key=lambda row: row[0]):
        print("  not followed", hex(at), target)
    print("reads of a:", [row.split("\t")[0] for row in table[1:] if row.split("\t")[5] != "-"])

    found, owners, pointed = texts(code)
    writers = set(WRITERS).union(*(children[w] for w in WRITERS))
    kinds = defaultdict(list)
    for at, uses in sorted(owners.items()):
        begin, end, lines = code.body(at)
        ops = {i.mnemonic for i in lines if any(i.address <= use < i.address + i.size for use in uses)}
        kinds[("writer" if at in writers else "other", tuple(sorted(ops)), len(uses))].append((hex(at), end - begin))
    print(f"{len(found)} places that start as one of the five names, {len(owners)} functions, {len(pointed)} pointers in data")
    for key, value in sorted(kinds.items()):
        print(" ", *key, value)


if __name__ == "__main__":
    main()
