"""MIT. Strict closure and independent placement for three drop-glue FDEs."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-node115-exact-copy-registration"))
import search as s

if not (__debug__):
    raise AssertionError()
TWIN = 0x4f34f60
SITES = (0x16e71a0, 0x475ccd0, 0x4763890)
WORK = Path("work/i11355a")
WORK.mkdir(exist_ok=True, parents=True)
exe = WORK / "place"
subprocess.run(["rustc", "+1.95.0", "--edition=2021", HERE / "place.rs", "-o", exe], check=True)
im = s.Image()
print("RE-001 #11355", s.SHA)
reg = [w for w in s.load_registry(s.ROOT)["windows"] if w["target"] == "node115"]
twin, = [w for w in reg if w["start"] == TWIN]
src = s.Sources()
body = src.body(twin)
rows = s.fields(im, TWIN, src.relocations(twin))
refs = im.refs(TWIN)[1]
if not (len(rows) == len(refs) == 21):
    raise AssertionError()
if not (all((r["offset"], r["width"], r["addend"], r["kind"]) ==
           (o, 4, -4, 4 if k == "c" else 9) for r, (o, k, _, _) in zip(rows, refs))):
    raise AssertionError()
if not (s.qualifies(body, im, TWIN, rows)[0]):
    raise AssertionError()
print("source", s.sha(body), "twin", hex(TWIN), "fields", len(rows))
args = [str(v) for o, _, x, _ in refs for v in (o, x)]


def closure(a, b, seen):
    """Exhaust changed edges. Only accept the observed record and string layout."""
    if (a, b) in seen:
        return
    seen.add((a, b))
    left, right = im.refs(a), im.refs(b)
    if not (left[2] and right[2] and left[0] == right[0]):
        raise AssertionError()
    print("fde", hex(a), hex(b), len(left[0]), "fields", len(left[1]))
    for (o, k, x, n), (p, j, y, m) in zip(left[1], right[1], strict=True):
        if not ((o, k, n) == (p, j, m)):
            raise AssertionError()
        if x == y:
            continue
        print(" edge", o, k, hex(x), hex(y))
        if k == "c":
            closure(x, y, seen)
            continue
        if not (x == 0x64b0ba0 and im.extent(x) == im.extent(y) == 24):
            raise AssertionError()
        for addr in (x, y):
            if not ([i for i in range(24) if addr+i in im.rel] == [0]):
                raise AssertionError()
        if not (im.read(x+8, 16) == im.read(y+8, 16)):
            raise AssertionError()
        u, v = im.rel[x], im.rel[y]
        if not (im.extent(u) == im.extent(v) == 33):
            raise AssertionError()
        if not (im.read(u, 33) == im.read(v, 33)):
            raise AssertionError()
        print(" string", hex(u), hex(v), im.read(v, 33))


def corrupt(site, addr):
    # Fresh comparator and cleared decoded cache prevent a cached positive.
    sec = im.section(addr)
    i = sec["offset"] + addr - sec["address"]
    im.raw[i] ^= 1
    im.refs.cache_clear()
    result = s.Compare(im).same(TWIN, site)
    im.raw[i] ^= 1
    im.refs.cache_clear()
    if not (result is not None):
        raise AssertionError()
    print("reject", hex(addr), result[0], result[1])


im.raw = bytearray(im.raw)
out = []
for site in SITES:
    end = site + len(body)
    if not (im.frames[site] == end and im.frames[TWIN] == TWIN + len(body)):
        raise AssertionError()
    ident = f"node115-xcopy-{site:x}"
    conflicts = [w["id"] for w in reg if w["start"] < end and w["end"] > site]
    if not (not conflicts or conflicts == [ident]):
        raise AssertionError(conflicts)
    if not (s.Compare(im).same(TWIN, site) is None):
        raise AssertionError()
    closure(TWIN, site, set())
    target = im.read(site, len(body))
    c = s.compare(body, target, rows)
    if not (c["relocation_qualified"] and c["equal_non_relocation_bytes"] == 285):
        raise AssertionError()
    linked = subprocess.check_output([exe, str(site), twin["source"]["path"], *args])
    if not (linked == target):
        raise AssertionError()
    print(hex(site), s.sha(target), "raw", c["raw_equal_bytes"], "fixed 285/285 placed 369/369")
    for addr in (site, site+89, im.rel[0x640b878 if site == SITES[0] else 0x6496c78]+32):
        corrupt(site, addr)
    out.append(dict(twin, id=ident, start=site, end=end, target_body_sha256=s.sha(target),
                    label=f"Drop glue, strict copy of 0x4f34f60 at {site:#x}",
                    boundary_basis="Complete .text FDE, matched to 369-byte Rust STT_FUNC via registered twin",
                    source_kind=s.KIND["strict"], evidence=str((HERE/"evidence.json").relative_to(s.ROOT)),
                    relocations={"path": str((HERE/"evidence.json").relative_to(s.ROOT)),
                                 "pointer": ["relocations"]}))

for name, obj in [("candidates.json", dict(schema_version=1, windows=out)),
                  ("evidence.json", dict(target_sha256=s.SHA, twin=twin["id"], relocations=rows,
                                         starts=SITES, depth=s.DEPTH))]:
    data = json.dumps(obj, indent=2) + "\n"
    (WORK/name).write_text(data)
    if (HERE/name).exists():
        if not ((HERE/name).read_text() == data):
            raise AssertionError()
