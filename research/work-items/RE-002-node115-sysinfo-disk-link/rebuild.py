"""Rebuild the remaining sysinfo disk and network codegen units for Linux node 115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
WALK = HERE.parent/"RE-002-node115-sysinfo-walk-link"
SCRIPT = WALK/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "670b1a145c7a564d8e3cbe81f72351cd0d2084eaa667639930b11f270cc9321a":
    raise ValueError("changed utility proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
bridge = prior.bridge
PREFIX = "e952b733c950b6941d974727fc89e0ba8cffc09658648533f05bd8657d6c85f0"
FIRST, STOP = prior.STOP, 0x5cd2c60
A, B = "bridge-14", "bridge-15"
GROUPS = ((A, (16, 23, 21, 42, 45, 48, 51, 58, 68, 82, 90, 95, 97, 99)),
          (B, (3, 7, 8, 11, 17, 20, 22, 23, 27, 31, 34, 37)))
SECTIONS = [(u, i) for u, sections in GROUPS for i in sections]


def load(args):
    e = prior.load(args)
    prior.data(e)
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=e.bridge["registry_sha256"],
                    earlier_registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=bridge.LOCK, archive=e.cpu["archive"], alternatives=[], switches=[],
                    locations=[], tables=[], literals=[], placements=[], merged=[])
    e.helpers, e.alts = {}, {}
    cursor = FIRST
    for u, i in SECTIONS:
        opts = prior.pool.fixed(e, u, i, FIRST, STOP)
        require(cursor in opts and e.placed.setdefault((u, i), cursor) == cursor, "section "+hex(cursor))
        e.alts[cursor] = [x for x in opts if x != cursor]
        cursor = (e.frames[cursor]["end"]+15)&-16
    require(cursor == STOP and sorted(x for x in e.frames if FIRST <= x < STOP) ==
            [e.placed[key] for key in SECTIONS], "all disk and network FDEs")
    return e


def helpers(e):
    for i in (9, 14, 19, 21, 25):
        u = "bridge-08"
        opts = base.options(e, u, i)
        dest, = [x for x in opts if 0x5cc65b0 <= x < bridge.FIRST]
        e.placed[u, i] = dest
        e.alts[dest] = [x for x in opts if x != dest]
        e.report["placements"].append([u, i, dest, opts])
    u = "sys-std"
    canonical = base.options(e, u, 981)
    stat, = base.options(e, u, 983)
    readlink = e.placed[u, 985]
    va, = [x for x in canonical if (e.frames[x]["end"]+15)&-16 == stat and x != readlink]
    require(canonical == [va, readlink] and "canonicalize" in e.objects[u].names[981] and
            "readlink" in e.objects[u].names[985], "two filesystem adapters")
    e.placed[u, 981] = va
    e.alts[va] = [readlink]
    e.helpers["path"] = dict(chosen=va, stat=stat, readlink=readlink, options=canonical)


def data(e):
    helpers(e)
    word = e.objects[A].data(89)
    require(len(word) == 16 and e.objects[A].names[89] == ".rodata.cst16", "insert mask")
    opts = [e.rb+h.start() for h in re.finditer(b"(?="+re.escape(word)+b")", e.ro) if (e.rb+h.start())%16 == 0]
    dest, = [x for x in opts if x < e.cpu["merge_bounds"][0]]
    e.extra[A, 89, 0] = dest
    e.alts[dest] = [x for x in opts if x != dest]
    e.report["merged"].append([A, 89, word.hex(), dest, opts])
    pos = e.data[prior.B, 116]+len(e.objects[prior.B].data(116))
    table = prior.system.jump(e, B, 5, 3, pos)
    require(len(table) == 504, "error-kind table")
    pos += len(table)
    obj = e.objects[B]
    require(obj.names[46] == ".rodata.cst16" and obj.names[47] == ".rodata.cst4", "merged disk words")
    for offset in (0, 16):
        word = obj.data(46)[offset:offset+16]
        opts = [e.rb+h.start() for h in re.finditer(re.escape(word), e.ro) if (e.rb+h.start())%16 == 0]
        dest, = [x for x in opts if x < e.cpu["merge_bounds"][0]]
        e.extra[B, 46, offset] = dest
        e.alts[dest] = [x for x in opts if x != dest]
        e.report["merged"].append([B, 46, offset, word.hex(), dest, opts])
    wanted = sorted({j for i in GROUPS[1][1] for p, k, (s, _, j, v), add in obj.relocations(i)
                     if 45 <= j <= 54 and j not in (46, 47)})
    require(wanted == [45, 54], "only two ordinary disk literals referenced")
    for i in wanted:
        word = obj.data(i)
        require(word == e.ro[pos-e.rb:pos-e.rb+len(word)], "disk literal "+str(i))
        e.data[B, i] = pos
        e.report["literals"].append([B, i, pos, word.decode()])
        if i == 54:
            e.alts[pos] = [e.rb+h.start() for h in re.finditer(re.escape(word), e.ro) if e.rb+h.start() != pos]
        pos += len(word)
    pos = e.data["pool-15", 43]+24
    for i in (55, 57, 59, 61):
        ray.location(e, B, i, pos)
        e.alts[pos] = [x for x in e.report["locations"][-1][-1] if x != pos]
        pos += 24
    return table


def link(e, u, i):
    if (u, i) in ((B, 7), (B, 22)):
        obj = e.objects[u]
        va = e.placed[u, i]
        raw = obj.data(i)
        require(not obj.relocations(i) and raw == base.expected(e, va), "prior raw section")
        bad = bytes([raw[0]^1])+raw[1:]
        require(bad != raw, "raw section control")
        build = dict(unit=u, section_index=i, symbol=base.url.symbol(obj.names[i][6:]), fields=[],
                     controls=[[0, digest(bad)]], mutation="xor_first_byte", control_offset=0, control_sha256=digest(bad))
        return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency="rust-core", builds=[build],
                    unlinked_sha256=digest(raw), sha256=digest(raw), before_raw_equal_bytes=len(raw)), raw
    row, body = bridge.link(e, u, i)
    if (u, i) == (B, 3):
        row["dependency"] = "rust-std"
    return row, body


def rebuild(args, tmp):
    e = load(args)
    tables = data(e)
    proof = json.loads(db.checked(WALK/"linked-comparison.json", PREFIX))
    prefix, = proof["runs"]
    previous = db.checked(WALK/"linked-text.bin", proof["text_sha256"])
    start = prefix["first"]
    require(start == 0x5caca20 and prefix["stop"] == FIRST and len(previous) == FIRST-start,
            "adjacent utility image")
    rows, covered, layout, code, joined = [], [], [], bytearray(), bytearray()
    for u, i in SECTIONS:
        row, body = link(e, u, i)
        va = row["start"]
        end = e.frames[va]["end"]
        layout.append(dict(start=va, end=end, offset=len(joined)))
        joined.extend(body)
        old = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if old:
            r, = old
            require(r["start"] == va and r["end"] == end and
                    r["target_body_sha256"] == row["sha256"], "registry extent")
            before = r["source"]["body_sha256"]
            row.update(id=r["id"], length=len(body), component=r["component"], dependency=r["dependency"],
                       prior_sha256=before)
            if before == row["sha256"]:
                require(u == B and i in (7, 17, 20, 22, 23, 27), "prior match")
                row.update(status="previously_covered", offset=va-start)
                covered.append(row)
                continue
            require(before == row["unlinked_sha256"], "unlinked source section")
            row.update(status="upgrade")
        else:
            row.update(id=f"node115-sysinfo-disk-{va:x}", end=end, status="new")
        row["offset"] = len(code)
        code.extend(body)
        rows.append(row)
    require(len(rows) == 20 and len(covered) == 6, "disk cohort")
    local = base.codec.uw.z.align_text(tmp, layout, joined, FIRST)
    require(len(local) == STOP-FIRST and local == e.text[FIRST-e.base:STOP-e.base], "aligned disk image")
    text = previous+local
    methods = [v for v in e.frames if start <= v < STOP]
    require(len(methods) == prefix["methods"]+len(SECTIONS) and text == e.text[start-e.base:STOP-e.base],
            "unmasked contiguous image")
    padding = len(text)-sum(e.frames[v]["end"]-v for v in methods)
    runs = [dict(first=start, stop=STOP, methods=len(methods), offset=0, bytes=len(text),
                 padding=padding, sha256=digest(text))]
    e.report.update(helpers=e.helpers, records=rows, previously_covered=covered, runs=runs,
                    prefix_sha256=PREFIX,  code_bytes=len(code), code_sha256=digest(code),
                    switch_sha256=digest(tables), text_sha256=digest(text))
    return {"linked-code.bin": code, "linked-text.bin": text, "switches.bin": tables,
            "linked-comparison.json": (json.dumps(e.report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate", "snapshot"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, content in outputs.items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(content)
        else:
            require((HERE/name).read_bytes() == content, "changed "+name)
        print(digest(content), name)
