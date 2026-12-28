"""RE-001 #3914. Bind JSON modes to the names carried by the MessagePack action arms."""
from functools import lru_cache
import json
from pathlib import Path
import runpy
import struct
import sys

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

R = runpy.run_path(str(HERE / "replay.py"))
C, require, uc = R["C"], R["require"], R["uc"]
JSON, MSG, LABELS, VARIANTS = R["ACTION"], 0x4686df0, 0x6491fa8, 0x6491df8
ROOTS = (
    (R["STATE"], 0x27a, R["QUORUM"]), (R["STATE"], 0x410, R["QUORUM"]),
    (R["QUORUM"], 0x163, JSON),
    (R["STATE"], 0x35b, 0x3c7b1d0), (R["STATE"], 0x5f2, 0x3c7b1d0),
    (0x3c7b1d0, 0x232, 0x3739a70), (0x3739a70, 0xa2, JSON),
    (0x3c7b1d0, 0xf1, 0x37aabf0), (0x37aabf0, 0x87, 0x3f536d0),
    (0x3f536d0, 0x120, JSON),
    (JSON, 0xe8, 0x3f7d580), (0x3f7d580, 0xaf, 0x468f3a0),
    (MSG, 0x1a, 0x3149050), (0x3149050, 0x4d6, 0x468fbd0),
)
# rank, type, JSON arm, MessagePack arm, named visitor, string selector, first child table
ARMS = {
    "kkk": (104, "TwapSettings", 0x1662, 0x1193, 0x2f38590, 0x3fb87b0, 0x7d6fd4),
    "mmm": (106, "TrailingStopSettings", 0x412, 0x1ca, 0x2f35580, 0x3fb6e50, 0x7d6e2c),
}


def paths(t, image):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    @lru_cache(None)
    def body(addr):
        n = t.fdes[addr]["end"]-addr
        return {i.address-addr: i for i in md.disasm(t.body(addr, n), addr)}

    def call(addr, off, dest):
        ins = body(addr)[off]
        require(ins.bytes[0] == 232 and dest in t.fdes and
                addr+off+5+struct.unpack_from("<i", ins.bytes, 1)[0] == dest, "call")

    def lea(addr, off):
        ins = body(addr)[off]
        require(ins.mnemonic == "lea" and "[rip " in ins.op_str and ins.size == 7, "lea")
        return addr+off+7+struct.unpack_from("<i", ins.bytes, 3)[0]

    def field(base, rank):
        slot = base+16*rank
        n, = struct.unpack("<Q", image.read(slot+8, 8))
        return image.read(image.relative(slot), n).decode()

    def table(addr, off, ranks):
        base = lea(addr, off)
        for rank, expected in ranks:
            rel, = struct.unpack("<i", image.read(base+4*rank, 4))
            require(base+rel == addr+expected and expected in body(addr), "relative slot")
        return base

    for edge in ROOTS:
        call(*edge)
    require(lea(0x468f3a0, 0x41b) == lea(0x468fbd0, 0x416) == LABELS, "action keys")
    keys = [field(LABELS, i) for i in range(114)]
    require(len(set(keys)) == 114, "distinct keys")
    require([field(VARIANTS, i) for i in range(4)] == list("entm"), "mode keys")
    for key, (rank, name, js, mp, fn, selector, first) in ARMS.items():
        child = R["MODES"][key][0]
        require(keys[rank] == key and t.fdes[child]["end"] == child+805, "child")
        require(table(JSON, 0x17e, [(rank, js)]) == 0x7d9b20 and
                table(MSG, 0x32, [(rank, mp)]) == 0x7d4794, "action tables")
        require(body(JSON)[js].bytes == bytes.fromhex("488d7c2408"), "JSON result pointer")
        call(JSON, js+5, child)
        label = lea(MSG, mp)
        require(image.read(label, len(name)) == name.encode() and lea(MSG, mp+7) == VARIANTS
                and body(MSG)[mp].op_str.startswith("rdx,") and body(MSG)[mp+7].op_str.startswith("r8,")
                and body(MSG)[mp+17].bytes == b"\xb9"+struct.pack("<I", len(name))
                and body(MSG)[mp+22].bytes == bytes.fromhex("41b904000000"), "type and variants")
        call(MSG, mp+31, fn)
        call(child, 0x8a, selector)
        call(child, 0xe9, 0x3f7b020)
        require(lea(selector, 0xda) == lea(0x3f7b020, 0xcb) == VARIANTS, "JSON variants")
        require(table(child, 0x94, enumerate([0x142, 0xa4, 0x13d, 0x290, 0x12d])) == first and
                table(child, 0xf8, enumerate([0x108, 0x22f, 0x161, 0x17c, 0x14a])) == first+20,
                "mode tables")
        for off in (0x10b, 0x164, 0x232):
            call(child, off, 0x3fd2750)
        call(child, 0x17f, 0x3ef3110)
        print(rank, key, hex(child), name, hex(label), "10 slots")


def extract(t, folder):
    defs = C["Definitions"](folder, "trading-state")
    (o, s, b), = [pos for pos, (n, _) in defs.positions.items()
                  if n == 6707 and uc.same_code(*pos[0].body(*pos[1:], n), t.body(JSON, n))]

    def linked(ref, off):
        obj, sec, start, _ = ref
        kind, idx, add = obj.relocations(sec)[start+off]
        require((kind, add) == (4, -4), "direct field")
        return defs.resolve(obj, idx)

    parent = o, s, b, 6707
    entries = {hex(JSON): C["helper"](*parent)}
    for key, (_, name, js, _, _, selector, _) in ARMS.items():
        symbol, ref = linked(parent, js+6)
        require("votes.." + name in symbol, "mode derive")
        entries[key] = dict(symbol=symbol, **C["helper"](*ref))
        for off, va in ((0x8b, selector), (0xea, 0x3f7b020), (0x10c, 0x3fd2750),
                        (0x14f, 0x3fd2750), (0x185, 0x3fd2750), (0x164, 0x3ef3110)):
            sym, target = linked(ref, off)
            row = dict(symbol=sym, **C["helper"](*target))
            require(entries.setdefault(hex(va), row) == row, "repeated helper")
    return dict(target_sha256=uc.SHA256, objects=entries)


def compare(t, doc):
    require(doc["target_sha256"] == uc.SHA256, "target")
    for key, row in doc["objects"].items():
        code = bytes.fromhex(row["code"])
        if key in ARMS:
            va = R["MODES"][key][0]
            require(len(code) == 744 and C["compare"](t, va, row)[0] == "extent", "child length")
        else:
            va = int(key, 16)
        n = t.fdes[va]["end"]-va
        node = t.body(va, n)
        skip = {j for at, _, _ in row["fields"] for j in range(at, at+4)}
        diff = [i for i, (a, b) in enumerate(zip(code, node)) if a != b and i not in skip]
        frame = C["V"]["frame"](t.frame(va))
        changed = sorted(k for k in frame if frame[k] != row["unwind"][k])
        if va == JSON:
            require(n == len(code) == 6707 and not diff and changed == ["cfa"], "parent")
            raw, made = (bytes.fromhex(f["cfa"]) for f in (frame, row["unwind"]))
            require(raw == made+bytes(4) and uc.trimmed(raw) == made, "parent CFA padding")
            print("parent FDE has four extra DW_CFA_nop bytes")
        elif key not in ARMS:
            require(C["compare"](t, va, row) == ("match", []), "helper")
        print(hex(va), len(code), n, len(skip)//4, "fields", "first fixed delta",
              hex(diff[0]) if diff else "-", "frame differences", changed)


if __name__ == "__main__":
    check_manifest()
    target = uc.load_target()
    print("node #115", uc.SHA256)
    paths(target, C["V"]["R"]["E"].Image())
    doc = json.loads((HERE / "objects.json").read_bytes())
    for directory in sys.argv[1:]:
        require(extract(target, Path(directory)) == doc, "object replay")
    compare(target, doc)
