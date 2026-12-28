"""RE-001 #3914. Second vote bulk loader, including nested queue cleanup in both copies."""
from collections import Counter
from hashlib import sha256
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

PRIOR = HERE.parent / "RE-001-i3914-vote-loader-115"
P = runpy.run_path(str(PRIOR / "check.py"))
uc, x, require = P["uc"], P["x"], P["require"]
FIRST, SECOND = P["START"], 0x4D08D80
TREE, COUNT, ITER, LEAF, ROWS = (P[name] for name in ("TREE", "COUNT", "ITER", "LEAF", "ROWS"))
EDGES = (
    (0x47cbfd0, 0x348, 0x4bdcd90), (0x47cbfd0, 0x12cc, 0x4bdcd90),
    (0x4bdcd90, 0x135, 0x59800e0), (0x4bdcd90, 0x1e3, 0x59aadb0),
    (0x4bdcd90, 0x4f8, 0x59ae1b0), (0x59800e0, 0x233, 0x4db6240),
    (0x59aadb0, 0x1e9, 0x4db6240), (0x59ae1b0, 0x1f1, 0x4db6240),
    (0x4db6240, 0x58, 0x515fb50), (0x515fb50, 0xd2, SECOND),
    (0x5378220, 0x6fa, 0x4dca560), (0x4dca560, 0xbe, 0x516c600),
    (0x516c600, 0xe8, SECOND),
)
# Iterator, discarded record, pending record, deque, nested key, map pair, outer key.
HELPERS = {
    FIRST: (0x282b3d0, 0x277c620, 0x1c56b50, 0x24fd190, 0x24b47e0, 0x24acb80, 0x26b2250),
    SECOND: (0x59d1f30, 0x594f690, 0x4c2c400, 0x585dd60, 0x57e2cc0, 0x57da120, 0x4df9000),
}


def direct(target, caller, offset, dest):
    body = target.body(caller, target.fdes[caller]["end"]-caller)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = next(i for i in md.disasm(body, caller) if i.address == caller+offset)
    require(ins.mnemonic == "call" and ins.bytes[0] == 232 and dest in target.fdes and
            ins.address+5+struct.unpack_from("<i", ins.bytes, 1)[0] == dest, "direct edge")


def verify(directory=None):
    target = uc.load_target()
    print("node #115", uc.SHA256)
    require(target.fdes[SECOND]["end"] == SECOND+2273 and uc.SHA256 == P["SHA"], "extent")
    for edge in EDGES:
        direct(target, *edge)
    for loader, (it, child, pending, queue, key, pair, action) in HELPERS.items():
        for off, dest in ((0x20c, action), (0x298, queue)):
            direct(target, loader, off, dest)
        for off in (0x40, 0x8f):
            direct(target, it, off, child)
        for off, dest in ((0x80, key), (0x9e, pair), (0xbf, key), (0xd4, pair)):
            direct(target, queue, off, dest)
    print(len(EDGES), "tracker path calls and 16 cleanup edges")
    doc = json.loads((HERE / "records.json").read_bytes())
    row, = doc["records"]
    body = (HERE / "bodies.bin").read_bytes()
    prev, = json.loads((PRIOR / "records.json").read_bytes())["records"]
    require(doc["target_sha256"] == uc.SHA256 and row["start"] == SECOND and
            row["end"] == SECOND+len(body) and sha256(body).hexdigest() == row["source_body_sha256"]
            and body == (PRIOR / "bodies.bin").read_bytes() and row["relocations"] == prev["relocations"]
            and row["symbol"] == prev["symbol"], "common compiled body")
    raw = target.body(SECOND, len(body))
    covered, mapping = set(), {}
    for field, old, new in zip(row["relocations"], prev["resolution"], row["resolution"], strict=True):
        off = field["offset"]
        require(off == old["offset"] == new["offset"] and old["symbol"] == new["symbol"]
                and field["kind"] in (2, 4, 9) and field["addend"] == -4 and field["width"] == 4
                and body[off:off+4] == bytes(4), "field")
        for start, record in ((FIRST, old), (SECOND, new)):
            require(start+off+4+struct.unpack("<i", target.body(start+off, 4))[0]
                    == record["field_target"], "binding")
        a, b = old["field_target"], new["field_target"]
        require(mapping.setdefault(a, b) == b, "repeated destination")
        covered.update(range(off, off+4))
    require(len(covered) == 196 and all(i in covered or b == raw[i] for i, b in enumerate(body)),
            "fixed bytes")
    require(len(mapping) == len(set(mapping.values())), "destination bijection")
    frame = P["pack"](target.frame(SECOND))
    require(frame == P["pack"](target.frame(FIRST)) == json.loads((PRIOR / "frames.json").read_bytes()),
            "frame")
    if directory:
        require(P["compiled"](directory / "first", row) == P["compiled"](directory / "second", row)
                == (body, frame), "rebuild")
        small, other = P["compiled"](directory / "control", row, True)
        require(len(small) == 2249 and other["lsda"] != frame["lsda"], "negative control")
    print(len(mapping), "destinations", sum(a != b for a, b in mapping.items()), "changed",
          len(frame["sites"]), "LSDA sites")


def words(*values):
    return struct.pack("<" + "Q"*len(values), *values)


class Queue(P["Loader"]):
    def trial(self, start, n, capacity, head, used):
        self.frees = []
        self.real = set(HELPERS[start])
        m = self.memory
        m.reset(0x40000)
        for slot, hook in ((0x64df568, Queue.copy), (0x64df508, Queue.copy), (0x64df4a0, Queue.free)):
            m.statics[slot] = slot
            self.slots[slot] = hook
        m.put_bytes(TREE, words(LEAF, 0))
        m.write(COUNT, 8, 0)
        m.put_bytes(ITER, words(136) + bytes(264) + words(ROWS, ROWS, n, ROWS+272*n))
        m.put_bytes(LEAF, bytes(3008))
        expected = []
        for i in range(n):
            queue = x.HEAP_BASE+0x8000+4096*i
            tag = 130+i%5
            row = words(tag) + bytes([i])*232 + words(capacity, queue, head, used)
            m.put_bytes(ROWS+272*i, row)
            for j in range(used):
                slot = queue+304*((head+j) % capacity)
                digests = 0x610000000+i*0x10000+j*0x1000
                addresses = digests+0x800
                entry = words(130+j%4)+bytes(232)+words(j+1, digests, 0, 0, j+2, addresses, 0, 0)
                m.put_bytes(slot, entry)
                if i+1 < n:
                    expected.extend([(digests, 32*(j+1), 0), (addresses, 20*(j+2), 0)])
            if i+1 < n and capacity:
                expected.append((queue, 304*capacity, 0))
        self.run(start, {x.RDI: TREE, x.RSI: ITER, x.RDX: COUNT})
        require(m.read(COUNT, 8) == m.read(LEAF+0xbba, 2) == min(1, n), "leaf count")
        if n:
            require(m.bytes_at(LEAF, 272) == row, "last input")
            expected.append((ROWS, 272*n, 0))
        require(self.frees == expected, "nested releases")
        return m.bytes_at(LEAF, 3008), self.frees


def replay():
    image = x.load_image(expected=P["SHA"])
    loaders = [Queue(image), Queue(image)]
    counts = Counter()
    for capacity in (0, 1, 2, 3, 5, 8):
        for head in range(max(1, capacity)):
            for used in range(capacity+1):
                for n in (0, 1, 2, 3, 6):
                    rows = [m.trial(a, n, capacity, head, used)
                            for a, m in zip((FIRST, SECOND), loaders)]
                    require(rows[0] == rows[1], "loader difference")
                    counts["trials"] += 1
                    counts["releases"] += len(rows[0][1])
                    counts["wrapped"] += n >= 2 and head+used > capacity
    print("per loader", dict(counts))
    for start, loader in zip((FIRST, SECOND), loaders):
        require(set(HELPERS[start][3:]) <= loader.seen, "nested paths")
        at = start+0x2b9
        require(loader.read_code(at, 4) == words(304)[:4], "stride")
        try:
            Queue(image, {at: 0x31}).trial(start, 2, 3, 2, 3)
        except ValueError as err:
            require(str(err) == "nested releases", "unexpected failure")
        else:
            raise ValueError("accepted changed stride")
    print("rejected 305-byte release stride at both loaders")


if __name__ == "__main__":
    check_manifest()
    verify(Path(sys.argv[1]) if len(sys.argv) == 2 else None)
    replay()
