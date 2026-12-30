"""Follow retention's actual ET_REL calls and verify the linked #115 operands."""
from pathlib import Path
import json
import sys
import capstone

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parents[1] / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, load_image, require, sha

im = load_image()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print(SHA256, sys.version.split()[0], capstone.__version__)
slot = 0x64df4a0
require(im.relative()[slot] == 0x635de30, "allocator slot")


def extract(folder):
    funcs = {}
    for filename in folder.glob("probe.probe.*.o"):
        obj = Object(filename.read_bytes())
        for sec, (name, body, _) in obj.functions.items():
            edges = [(off, kind, add, ref[0].removeprefix(".text.")) for off, kind, add, ref in obj.edges(sec)]
            funcs[name] = body, edges

    def follow(name, pos, key):
        body, edges = funcs[name]
        label, = [n for o, k, a, n in edges if (o, k, a) == (pos, 4, -4) and key in n]
        require(body[pos-1] == 0xe8, "direct call")
        return label

    collect = follow("tail", 91, "18from_iter_in_place")
    labels = [collect, follow(collect, 70, "8try_fold"), follow(collect, 452, "InPlaceDst"),
              follow(collect, 460, "8IntoIter")]
    return [(n, *funcs[n]) for n in labels]


def direct(site, dest):
    require(at(im, site, 5) == b'\xe8' + (dest-site-5).to_bytes(4, "little", signed=True), "target call")
    print(hex(site), "calls", hex(dest))


def valid(a, body, native, fields):
    if len(body) != len(native):
        return False
    mask = set()
    for off, kind, add, symbol in fields:
        if (kind, add, symbol) != (9, -4, "_rjem_sdallocx"):
            return False
        disp = int.from_bytes(native[off:off+4], "little", signed=True)
        if a + off + 4 + disp != slot:
            return False
        mask.update(range(off, off+4))
    return all(i in mask or x == y for i, (x, y) in enumerate(zip(body, native)))


w = Path(sys.argv[1])
rows = extract(w / "a")
require(rows == extract(w / "b"), "build drift")
direct(0x38c529f, 0x3d5dab0)
for off, dest in [(0x45, 0x37c1330), (0x1bc, 0x3d65110), (0x1d1, 0x3d55c50), (0x1d9, 0x3d65110)]:
    direct(0x3d5dab0 + off, dest)
records = []
data = b""
for (a, size, dep), (name, body, edges) in zip([
        (0x3d5dab0, 486, "rust-alloc"), (0x37c1330, 323, "rust-core"),
        (0x3d55c50, 120, "rust-core"), (0x3d65110, 123, "rust-alloc")], rows, strict=True):
    require(im.exact_fde(a) == (a, a+size), "FDE")
    native = at(im, a, size)
    rel = [dict(offset=o, kind=k, addend=d, width=4, symbol=n) for o, k, d, n in edges]
    rec = dict(address=hex(a), size=size, target_sha256=SHA256, target_body_sha256=sha(native),
               label=name, dependency=dep, source="compiler.hex", offset=len(data),
               source_length=len(body), source_sha256=sha(body), raw_match=body == native, fields=rel)
    records.append(rec)
    data += body
    print(hex(a), size, sha(native), len(body), sha(body))
    ins = list(md.disasm(native, a))
    require(sum(i.size for i in ins) == size, "decode")
    for i in ins:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    if a == 0x3d5dab0:
        require(len(body) == 478, "negative extent")
        rec["status"] = "extent mismatch"
        rec["raw_difference_offsets_common_extent"] = [j for j,(x,y) in enumerate(zip(body,native)) if x != y]
        continue
    require(len(edges) == 2 and valid(a, body, native, edges), "operand mismatch")
    require([i.address+i.size-a-4 for i in ins if "rip" in i.op_str] == [e[0] for e in edges], "RIP offsets")
    rec["comparison"] = compare(body, native, rel)
    rec["slot"] = hex(slot)
    rec["destination"] = hex(im.relative()[slot])
    for j in range(size):
        bad = bytearray(native)
        bad[j] ^= 1
        require(not valid(a, body, bad, edges), "accepted corruption")
    print("raw equal", rec["comparison"]["raw_equal_bytes"], "rejected", size, "mutants")
for file, content in [("compiler.hex", data.hex()), ("records.json", json.dumps(records, indent=2))]:
    if "--record" in sys.argv:
        (q/file).write_text(content+"\n", encoding="utf-8")
    require((q/file).read_text(encoding="utf-8") == content+"\n", "record drift")
