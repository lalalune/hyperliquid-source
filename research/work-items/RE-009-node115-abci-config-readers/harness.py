"""Shared static comparison of rustc object files with node 115 functions.

Functions are taken from the per-unit objects (-C save-temps), before linking, so every masked
field is a relocation emitted by rustc. Each masked field is then resolved in the node and bound:
literals by content, jump tables by their targets, calls and other data by a consistent mapping.
Nothing executes the node.
"""
import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
import byte_progress
import elf_index
from dispatch import LocalData

NODE = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT = (9, 41, 42)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        require(sha(self.data) == SHA256, "node identity")
        phoff, = struct.unpack_from("<Q", self.data, 32)
        count, = struct.unpack_from("<H", self.data, 56)
        self.segments, dynamic = [], None
        for i in range(count):
            kind, flags, off, va, _, size, _, _ = struct.unpack_from("<IIQQQQQQ", self.data, phoff + 56 * i)
            if kind == 1:
                self.segments.append((va, off, size, flags))
            if kind == 2:
                dynamic = (off, size)
        tags = {}
        for i in range(0, dynamic[1], 16):
            tag, value = struct.unpack_from("<QQ", self.data, dynamic[0] + i)
            tags.setdefault(tag, value)
        self.pointers = {}
        tables = [(tags[7], tags[8])] + ([(tags[23], tags[2])] if 23 in tags else [])
        for table, size in tables:
            base = self.offset(table)
            for i in range(0, size, 24):
                slot, info, addend = struct.unpack_from("<QQq", self.data, base + i)
                if info >> 32:
                    name, = struct.unpack_from("<I", self.data, self.offset(tags[6]) + 24 * (info >> 32))
                    start = self.offset(tags[5]) + name
                    self.pointers[slot] = self.data[start:self.data.index(0, start)].decode()
                else:
                    self.pointers[slot] = addend
        _, entries = elf_index.unwind_index(self.data)
        self.starts = sorted(e["start"] for e in entries)

    def offset(self, va):
        for start, off, size, _ in self.segments:
            if start <= va < start + size:
                return off + va - start
        raise ValueError(hex(va))

    def read(self, va, size):
        off = self.offset(va)
        return self.data[off:off + size]

    def body(self, start):
        """FDE start up to the next start, without int3 padding."""
        end = self.starts[bisect.bisect_right(self.starts, start)]
        return self.read(start, end - start).rstrip(b"\xcc")


class Function:
    def __init__(self, obj, name, index, body, fields):
        self.obj, self.name, self.index, self.body, self.fields = obj, name, index, body, fields
        self.relocations = [dict(offset=f["offset"], kind=f["kind"], addend=f["addend"]) for f in fields]


def functions(paths, token, strict=True):
    """Functions whose symbol contains token. A name with two bodies is an error, or left out if not strict."""
    out, definitions, ambiguous = {}, {}, set()
    for path in sorted(paths):
        obj = LocalData(Path(path).read_bytes())
        if not obj.symtab:
            continue
        strings = obj.read(obj.links(obj.symtab)[0])

        def text(offset, strings=strings):
            return strings[offset:strings.index(0, offset)].decode()

        tables = {}
        for i, sec in enumerate(obj.secs):
            if sec["type"] == 4 and obj.links(i)[0] == obj.symtab:
                tables.setdefault(obj.links(i)[1], []).append(i)
        obj.tables, obj.text, obj.definitions = tables, text, definitions
        for off, info, _, idx, value, size in obj.symbols:
            if info & 15 == 1 and 0 < idx < len(obj.secs) and size:
                definitions.setdefault(text(off), (obj, idx, value, size))
        for off, info, _, idx, value, size in obj.symbols:
            if info & 15 != 2 or not size or not 0 < idx < len(obj.secs) or token not in text(off):
                continue
            require(value == 0 and size == obj.secs[idx]["size"], text(off))
            name = text(off)
            item = Function(obj, name, idx, obj.read(idx), fields_of(obj, idx))
            if name in out and out[name].body != item.body:
                require(not strict, "ambiguous " + name)
                ambiguous.add(name)
            out[name] = item
    return [item for name, item in out.items() if name not in ambiguous]


def fields_of(obj, idx):
    rows = []
    for table in obj.tables.get(idx, []):
        for pos, info, addend in struct.iter_unpack("<QQq", obj.read(table)):
            off, _, _, section, value, _ = obj.symbols[info >> 32]
            rows.append(dict(offset=pos, kind=info & 0xFFFFFFFF, addend=addend, symbol=obj.text(off),
                             section=section, value=value))
    return sorted(rows, key=lambda r: r["offset"])


def end_gap(body, offset):
    """Bytes from the field to the end of its instruction (4 plus any immediate)."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    for insn in Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, 0):
        if insn.address < offset < insn.address + insn.size:
            return insn.address + insn.size - offset
    raise ValueError(offset)


def bind(node, start, native, fn):
    """Resolve each field in the node. Returns rows, or None when a literal or table differs."""
    rows = []
    for field in fn.fields:
        o, kind = field["offset"], field["kind"]
        gap = end_gap(fn.body, o)
        disp, = struct.unpack_from("<i", native, o)
        va = start + o + gap + disp
        row = dict(offset=o, kind=kind, symbol=field["symbol"] or fn.obj.secs[field["section"]]["name"])
        if kind in GOT:
            if va not in node.pointers:
                return None
            row["slot"] = hex(va)
            va = node.pointers[va]
        row["node"] = va if isinstance(va, str) else hex(va)
        home, sec, value, size = fn.obj.definitions.get(
            field["symbol"], (fn.obj, field["section"], field["value"], None))
        if 0 < sec < len(home.secs) and kind == 2:
            name = home.secs[sec]["name"]
            at = value + field["addend"] + gap
            if name.startswith(".rodata") and not home.tables.get(sec):
                if size is None:
                    width = re.search(r"cst([0-9]+)", name)
                    require(width or name.startswith(".rodata..L"), "literal without extent " + name)
                    size = int(width[1]) if width else len(home.read(sec)) - at
                    value = at
                want = home.read(sec)[at:value + size]
                require(want, "empty literal")
                row["literal"] = want.hex()
                if node.read(va, len(want)) != want:
                    return None
            elif name.startswith(".rodata"):
                targets, position = [], at
                entries = {r["offset"]: r for r in fields_of(fn.obj, sec)}
                while position in entries and entries[position]["section"] == fn.index:
                    e = entries[position]
                    targets.append(e["value"] + e["addend"] - (position - at))
                    position += 4
                require(targets, "unrecognised table " + name)
                found = [va + struct.unpack("<i", node.read(va + 4 * i, 4))[0] - start for i in range(len(targets))]
                row["jump_table"] = targets
                if found != targets:
                    return None
        rows.append(row)
    return rows


def consistent(rows, merged=None):
    """One node destination per source symbol and one symbol per destination, literals aside.
    merged maps a symbol to the identical function it stands for, see merges()."""
    merged = merged or {}
    forward, back = {}, {}
    for row in rows:
        if "literal" in row or "jump_table" in row:
            continue
        key, dest = merged.get(row["symbol"], row["symbol"]), row["node"]
        if forward.setdefault(key, dest) != dest or back.setdefault(dest, key) != key:
            return False
    return True


def identical(a, b, table, seen=()):
    """Same bytes, same relocations, and callees that are the same symbol or identical themselves."""
    if a == b or (a, b) in seen:
        return True
    if a not in table or b not in table or table[a].body != table[b].body:
        return False
    if table[a].relocations != table[b].relocations:
        return False
    return all(x["symbol"] and y["symbol"] and identical(x["symbol"], y["symbol"], table, (*seen, (a, b)))
               for x, y in zip(table[a].fields, table[b].fields))


def merges(rows, table):
    """Distinct compiled functions bound to one node address, when they are provably identical code.
    The compiler keeps one copy of such functions inside a unit. Others stay unmerged and fail consistent()."""
    first, out = {}, {}
    for row in rows:
        if "literal" in row or "jump_table" in row:
            continue
        lead = first.setdefault(row["node"], row["symbol"])
        if lead != row["symbol"] and identical(lead, row["symbol"], table):
            out[row["symbol"]] = lead
    return out


def match(node, start, fn):
    native = node.body(start)
    if len(native) != len(fn.body):
        return None
    result = byte_progress.compare(fn.body, native, fn.relocations)
    if not result["relocation_qualified"]:
        return None
    rows = bind(node, start, native, fn)
    if rows is None:
        return None
    return dict(start=start, end=start + len(native), target_body_sha256=sha(native),
                source_length=len(fn.body), source_body_sha256=sha(fn.body), symbol=fn.name,
                relocations=fn.relocations, bindings=rows, consistent=consistent(rows),
                comparison={k: v for k, v in result.items() if not isinstance(v, list)})


def census(node, fn):
    """Every FDE whose body, literals and jump tables agree with the compiled function."""
    sizes = []
    for i, start in enumerate(node.starts[:-1]):
        if 0 <= node.starts[i + 1] - start - len(fn.body) < 64:
            sizes.append(start)
    return [m for m in (match(node, s, fn) for s in sizes) if m]


def write_or_check(out, name, data, write):
    path = out / name
    if write:
        path.write_bytes(data)
    require(path.read_bytes() == data, name + " differs")
    print(name, sha(data))


def dump(value):
    return (json.dumps(value, indent=1) + "\n").encode()


def build(out, probe):
    """Build the committed probe and return the per-unit objects of its final crate."""
    import os
    import subprocess
    target = Path(out).resolve() / probe.parent.name
    env = {**os.environ, "CARGO_TARGET_DIR": str(target), "RUSTFLAGS": "-Csave-temps"}
    for stale in sorted((target / "release/deps").glob("app-*")):
        stale.unlink()
    for command in (["fetch", "--locked"], ["build", "--release", "--locked", "--offline"]):
        subprocess.run(["cargo", "+1.95.0", *command, "--manifest-path", str(probe / "Cargo.toml")],
                       cwd=ROOT, env=env, check=True)
    return sorted(p for p in sorted((target / "release/deps").glob("app-*.rcgu.o")) if p.read_bytes()[:4] == b"\x7fELF")


def run(packet, expected, write, out):
    """expected maps a node address to (symbol token, role). The census over every FDE of the same
    size must return exactly the listed addresses for each compiled body, so a copy cannot be missed
    or claimed by shape alone."""
    node = Node()
    print("node 115", SHA256)
    objects = build(out, packet / "probe")
    table, roles = None, {}
    for start, (token, role) in expected.items():
        roles.setdefault((token, role), []).append(start)
    blob, records, done = b"", [], set()
    for token in sorted({token for token, _ in roles}):
        for fn in functions(objects, token):
            hits = census(node, fn)
            print("%4d B %3d relocations %s" % (len(fn.body), len(fn.relocations), fn.name))
            print("       census", [hex(m["start"]) for m in hits])
            hits = [m for m in hits if m["start"] in expected and m["start"] not in done
                    and expected[m["start"]][0] == token]
            for m in hits:
                if not m["consistent"]:
                    table = table or {fn.name: fn for fn in functions(objects, "", strict=False)}
                    merged = merges(m["bindings"], table)
                    m["merged"] = merged
                    m["consistent"] = consistent(m["bindings"], merged)
                    for other, lead in merged.items():
                        print("       merged callee, %d identical bytes: %s = %s" % (len(table[lead].body), other, lead))
                require(m["consistent"], "inconsistent binding %x" % m["start"])
                done.add(m["start"])
                m["source_offset"] = len(blob)
                m["role"] = expected[m["start"]][1]
                records.append(m)
                c = m["comparison"]
                print("       %s %s: %d of %d bytes outside relocation fields equal, %d raw-equal of %d" % (
                    hex(m["start"]), m["role"], c["equal_non_relocation_bytes"], c["non_relocation_bytes"],
                    c["raw_equal_bytes"], c["bytes"]))
            if hits:
                blob += fn.body
    require(done == set(expected), "unmatched " + str([hex(s) for s in set(expected) - done]))
    records.sort(key=lambda r: r["start"])
    write_or_check(packet, "bodies.bin", blob, write)
    write_or_check(packet, "records.json", dump(dict(target_sha256=SHA256, records=records)), write)
    return records


def main(packet, expected):
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, help="scratch directory for the cargo build")
    parser.add_argument("--write", action="store_true", help="rewrite the committed evidence")
    args = parser.parse_args()
    run(packet, expected, args.write, args.out)
