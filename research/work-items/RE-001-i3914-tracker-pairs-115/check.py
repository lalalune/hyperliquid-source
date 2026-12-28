"""RE-001 #3914. Identify the Serde pair by both callers and the second element."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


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
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')
C = runpy.run_path(str(HERE.parent / "RE-001-i3914-reader-operands-115/calls.py"))
uc, require = C["uc"], C["require"]
PAIR, N = 0x41c25b0, 471
DOC = HERE / "records.json"
BODY = HERE / "pair.bin"
FIELDS = {
    0xec: (0x64e4d08, "to_hex_raw"), 0xf7: (0x41c6610, "write_str"),
    0x10f: (0x41cfd50, "17serialize_element"), 0x127: (0x41d4150, "3end"),
    0x15e: (0x64df4a0, "_rjem_sdallocx"), 0x187: (0x43bd910, "do_reserve_and_handle"),
    0x1a8: (0x43bd910, "do_reserve_and_handle"), 0x1cb: (0x64df4a0, "_rjem_sdallocx"),
    0x1d3: (0x63f0a50, "_Unwind_Resume"),
}
SLOTS = {0x64e4d08: 0x2eabb50, 0x64df4a0: 0x635de30}


def sha(data):
    return sha256(data).hexdigest()


def paths(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    edges = []
    def edge(a, off, dest, op=232):
        raw = t.body(a, t.fdes[a]["end"]-a)
        ins = next(i for i in md.disasm(raw, a) if i.address == a+off)
        require(ins.bytes[0] == op and ins.size == 5 and dest in t.fdes and
                ins.address+5+struct.unpack_from("<i", ins.bytes, 1)[0] == dest, "path")
        edges.append([a, off, dest])
    for parent, seq, buffered in [(0x367db10, 0x41394c0, False), (0x367f830, 0x4148b10, False),
                                  (0x367f100, 0x41359c0, True), (0x3683170, 0x4142310, True)]:
        edge(parent, 0x261 if buffered else 0x27c, seq)
        for off in ((0x2ae,) if buffered else (0x17b, 0x215)):
            edge(seq, off, PAIR)
    edge(PAIR, 0x10e, 0x41cfd50)
    edge(0x41cfd50, 0xe2, 0x367a450, 233)
    for off, seq, child, key in [(0x150, 0x4179f80, 0x41c1b80, 0x41d3320),
                                 (0x273, 0x4198600, 0x41bde90, 0x41ce910)]:
        edge(0x367a450, off, seq)
        for delta in (0x17b, 0x215):
            edge(seq, delta, child)
        edge(child, 0x77, key)
        edge(child, 0x8d, 0x41d2290)
    edge(0x41d2290, 0xe2, 0x46e1690, 233)
    return edges


def extract(t, directory, name):
    defs = C["Definitions"](directory, name)
    (o, s, b), = [p for p, (n, _) in defs.positions.items()
                  if n == N and uc.same_code(*p[0].body(*p[1:], n), t.body(PAIR, N))]
    record = C["helper"](o, s, b, N)
    roles = {}
    for offset, _, _ in record["fields"]:
        _, idx, _ = o.relocations(s)[b+offset]
        if offset == 0xec:
            symbol, ref = C["short"](o.text(o.syms[idx][0])), None
        else:
            symbol, ref = defs.resolve(o, idx)
        roles[str(offset)] = [symbol, ref[3] if ref else None]
        if offset == 0x10f:
            child, sec, start, size = ref
            rel = child.relocations(sec)
            key, = [(addr-start, k, i) for addr, (k, i, _) in rel.items()
                    if start <= addr < start+size and k == 4 and
                    any(r in defs.resolve(child, i)[0] for r in ("..ValueState", "..Signature"))]
            dest, inner = defs.resolve(child, key[2])
            record["second"] = [key[0], dest, inner[3]]
    record["roles"] = roles
    record["symbol"] = C["short"](defs.positions[o, s, b][1][0])
    return record


def compare(t, first, control):
    node = t.body(PAIR, N)
    code = bytes.fromhex(first["code"])
    require(t.fdes[PAIR]["end"] == PAIR+N and C["compare"](t, PAIR, first) == ("match", []), "frame or body")
    require("T0$C$T1" in first["symbol"] and "..ValueState" in first["second"][1], "pair role")
    require(code == bytes.fromhex(control["code"]) and first["fields"] == control["fields"]
            and C["compare"](t, PAIR, control) == ("match", []) and "..Signature" in control["second"][1],
            "wrong-value control")
    rels = []
    for offset, kind, add in first["fields"]:
        dest, role = FIELDS[offset]
        indirect = dest in SLOTS
        symbol, size = first["roles"][str(offset)]
        opcode = b"\xff\x15" if indirect else b"\xe8"
        require(node[offset-len(opcode):offset] == opcode and add == -4 and kind == (9 if indirect else 4)
                and role in symbol, "operand role")
        require(PAIR+offset+4+struct.unpack_from("<i", node, offset)[0] == dest, "destination")
        row = dict(offset=offset, width=4, kind=kind, addend=add, destination=dest, symbol=symbol)
        if indirect:
            require(t.slots[dest] == hex(SLOTS[dest]), "GOT")
            row["resolved"] = SLOTS[dest]
        rels.append(row)
    require([r["offset"] for r in rels] == list(FIELDS), "field set")
    mask = tuple((r["offset"], 4) for r in rels)
    fixed = set(range(N)) - {j for off, w in mask for j in range(off, off+w)}
    for i in fixed:
        flipped = node[:i] + bytes([node[i] ^ 1]) + node[i+1:]
        require(not uc.same_code(code, mask, flipped), "fixed corruption")
    edges = paths(t)
    print("node #115", uc.SHA256)
    print(len(edges), "direct edges including tail calls")
    print(hex(PAIR), N, "raw equal", sum(a == b for a, b in zip(code, node)), "fixed equal", len(fixed))
    print(len(rels), "relocations", len(first["unwind"]["sites"]), "LSDA sites", len(fixed), "mutations rejected")
    print("second elements", first["second"][2], "ValueState vs", control["second"][2], "Signature")
    return dict(target_sha256=uc.SHA256, source_sha256=sha(code), node_sha256=sha(node), edges=edges,
                relocations=rels, first=first, control=control)


def verify():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = uc.load_target()
    if args.build:
        first, second, control = [extract(t, args.build, name) for name in ("first", "second", "control")]
        require(first == second, "repeat build")
    else:
        require(not args.write, "build needed")
        stored = json.loads(DOC.read_bytes())
        first, control = stored["first"], stored["control"]
    doc = compare(t, first, control)
    if args.write:
        DOC.write_text(json.dumps(doc, indent=1, sort_keys=True)+"\n")
        BODY.write_bytes(bytes.fromhex(first["code"]))
    require(json.loads(DOC.read_bytes()) == doc and sha(BODY.read_bytes()) == doc["source_sha256"], "archive")


if __name__ == "__main__":
    check_manifest()
    verify()
