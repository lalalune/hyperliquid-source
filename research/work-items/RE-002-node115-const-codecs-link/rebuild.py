"""Link const-hex, const-oid and adjacent Rust formatters in Linux x86-64 node 115."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import struct
import tarfile
import tempfile
import tomllib
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FLOAT = HERE.parent/"RE-002-node115-std-float-link"
SCRIPT = FLOAT/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "a7abf28642207e6c6d918b6f6aa724f344dfa4edd6a1491fcebcf4adda19ab11":
    raise ValueError("changed libcore proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
LOCK = "2f54aedae8000dcfb04ed9c2bed799b8780a0f4d9aa8925a28fb9cf002036d5b"
REPORT = "80916cb4688e37cbba22657cdd78b86fd11246c27fe75099c49333315ef9fdc6"
FILES = "9cd3a0ed299ba8f0c35f42cfa785db8f0ad7e8304afddffb65bd98e3c69c9db7"
H, O, C, B = "const_hex", "const_oid", prior.C, prior.B
FIRST, SPLIT, ALIGNED, STOP = 0x167a940, prior.FIRST, prior.ALIGNED, prior.STOP
JOBS = [(H, 3), (H, 6), (H, 10), (H, 12), (O, 5), (O, 3), (O, 7), (O, 9), (O, 15), (O, 21)]


def archives(e, args):
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    for name in ("const-hex", "const-oid"):
        pkg, = [p for p in lock["package"] if p["name"] == name]
        stem = name+"-"+pkg["version"]
        raw = db.checked(args.crate.parent/(stem+".crate"), pkg["checksum"])
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            def read(path):
                return tar.extractfile(stem+"/"+path).read()
            license = tomllib.loads(read("Cargo.toml").decode())["package"]["license"]
            require(set(license.split(" OR ")) == {"MIT", "Apache-2.0"}, "upstream terms")
            for file in ("LICENSE-MIT", "LICENSE-APACHE"):
                require(read(file) == (HERE/(name+"-"+file)).read_bytes(), "upstream notice")
            commit = json.loads(read(".cargo_vcs_info.json"))["git"]["sha1"]
            e.report["archives"][stem] = dict(sha256=digest(raw), license=license, commit=commit)
            for m in tar.getmembers():
                if m.name.startswith(stem+"/src/") and m.name.endswith(".rs"):
                    e.paths[m.name] = tar.extractfile(m).read().splitlines()


def load(args):
    e = prior.load(args)
    prior.constants(e)
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=LOCK, libcore_sha256=prior.fmt.prior.LIBCORE, float_sha256=REPORT,
                    detector_sha256=FILES, alternatives=[], archives={}, locations=[], tables=[], literals=[])
    e.helpers, e.alts = {}, {}
    archives(e, args)
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for u in (H, O):
        path, = sorted(d.glob("constmethods-*."+u+"-*.rcgu.o.rcgu.o"))
        e.objects[u] = db.Object(path.read_bytes())
    cursor = FIRST
    for u, i in JOBS:
        obj = e.objects[u]
        require(cursor in base.options(e, u, i) and obj.sec[i][8] == 16 and
                cursor+len(obj.data(i)) == e.frames[cursor]["end"], "section extent "+hex(cursor))
        e.placed[u, i] = cursor
        cursor = (e.frames[cursor]["end"]+15)&-16
    require(e.frames[e.placed[O, 21]]["end"] == SPLIT and
            sorted(x for x in e.frames if FIRST <= x < SPLIT) == [e.placed[key] for key in JOBS], "unwind coverage")
    return e


def constants(e):
    hexobj, oid = e.objects[H], e.objects[O]
    e.data[H, 8] = base.literal(e, hexobj.data(8))
    e.data[H, 15] = base.literal(e, hexobj.data(15))
    words = []
    require(hexobj.names[5] == ".rodata.cst16" and len(hexobj.data(5)) == 176, "16-byte literals")
    for v in range(0, len(hexobj.data(5)), 16):
        word = hexobj.data(5)[v:v+16]
        ptr, = [e.rb+m.start() for m in re.finditer(b"(?="+re.escape(word)+b")", e.ro)
                if (e.rb+m.start())%16 == 0]
        e.extra[H, 5, v] = ptr
        words.append([v, ptr, word.hex()])
    require([x[1:] for x in words[:5]] == [x[1:] for x in words[6:]], "same decimal words")
    for _, ptr, _ in words[:6]:
        e.alts[ptr] = [other for _, other, _ in words[:6] if other != ptr]
    e.report["simd_words"] = words
    # The independent File operations proof places the two std_detect
    # GOT entries from a BSS gap and the complete initializer FDE.
    proof = HERE.parent/"RE-002-node115-std-files-link"/"linked-comparison.json"
    detect = json.loads(db.checked(proof, FILES))["globals"]
    for s, (slot, target) in zip(detect["symbols"], detect["got"], strict=True):
        require(e.slots[target] == [slot] and e.relative[slot] == target, "CPU feature dispatch")
        e.special[s] = slot
    ((cache, _), (init, _)) = detect["got"]
    e.alts[cache], e.alts[init] = [init], [cache]
    e.report["std_detect"] = detect
    # Match the complete source-ordered run, including short words
    # with hundreds of occurrences and the single period.
    indices = [32, 33, 34, 35, *range(38, 46)]
    ptr = base.literal(e, b"".join(oid.data(i) for i in indices))
    for i in indices:
        e.data[O, i] = ptr
        ptr += len(oid.data(i))
    for i, j in [(219, 1109), (224, 1153)]:
        require(e.objects[C].data(i) == e.objects[B].data(j), "same punctuation")
        e.data[C, i] = e.data[B, j]
    marker = e.extra[C, 223, 0]
    require(oid.data(23)[203:205] == e.ro[marker-e.rb:marker-e.rb+2], "format string")
    e.extra[O, 23, 203] = marker
    e.alts[e.extra[C, 30, 176]] = [e.extra[C, 30, 192]]
    e.alts[e.extra[C, 30, 192]] = [e.extra[C, 30, 176]]


def tables(e):
    oid = e.objects[O]
    for i in (28, 30, 36):
        (_, _, (_, _, j, _), _), = oid.relocations(i)
        pos, = [a-24 for a, dest in e.relative.items() if dest == e.placed[O, j]]
        ray.rand.table(e, O, i, pos)
    a, b = e.data[O, 30], e.data[O, 36]
    e.alts[a], e.alts[b] = [b], [a]
    # Three adjacent vtables anchor eight neighboring source locations.
    # Check all address candidates, including duplicated enumerate.rs.
    middle = e.data[O, 28]
    require(middle+32 == a == b-32, "consecutive vtables")
    for n, (u, i) in enumerate([(H, 17), (H, 19), (O, 24), (O, 26), (O, 46), (O, 48), (O, 50), (O, 52)]):
        pos = middle+(n-4)*24+(96 if n >= 4 else 0)
        ray.location(e, u, i, pos)
        e.alts[pos] = [p for p in e.report["locations"][-1][-1] if p != pos]
    # Between the hexadecimal decoder table and the OID error labels,
    # the eight signed displacements exactly fill the gap.
    fields = []
    for p, k, (_, _, j, v), add in oid.relocations(11):
        require((p, k, j, v) == (4*len(fields), 2, 9, 0), "Error match")
        fields.append((p, e.placed[O, j], add))
    raw = oid.data(11)
    pos = e.data[H, 15]+len(e.objects[H].data(15))
    require(len(fields) == 8 and pos+len(raw) == e.data[O, 32], "Error table extent")
    linked = db.prior.apply_pc32(raw, pos, fields)
    require(linked == e.ro[pos-e.rb:pos-e.rb+len(raw)], "all eight arms")
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        moved = fields.copy()
        moved[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, pos, moved)
        require(wrong != linked, "shifted switch arm")
        controls.append(digest(wrong))
    e.data[O, 11] = pos
    e.report["switch"] = dict(va=pos, fields=fields, controls=controls, sha256=digest(linked))
    return linked


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    fields = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        require(k in (2, 4, 9), "source field")
        key = (u, j, v) if j else e.definitions.get(s)
        if key in e.extra:
            require(k == 2, "merged literal")
            dest = e.extra[key]
        elif s in e.special:
            require(k == 9, "GOT binding")
            dest = e.special[s]
        else:
            dest = base.address(e, u, s, j, v, k)
        fields.append([p, k, prior.fmt.url.symbol(s or obj.names[j]), dest, add])
    linked = ray.apply(e, raw, va, fields)
    require(linked == base.expected(e, va), "complete FDE "+hex(va))
    controls = []
    for n, (p, _, _, _, _) in enumerate(fields):
        moved = [x.copy() for x in fields]
        moved[n][3] += 1
        wrong = ray.apply(e, raw, va, moved)
        require(wrong != linked, "shifted field")
        controls.append([p, digest(wrong)])
    for selected in sorted({f[3] for f in fields}):
        for other in e.alts.get(selected, []):
            trial = [[p, k, s, other if d == selected else d, add] for p, k, s, d, add in fields]
            wrong = ray.apply(e, raw, va, trial)
            require(wrong != linked, "alternate placement")
            e.report["alternatives"].append([va, selected, other, digest(wrong)])
    symbol = prior.fmt.url.symbol(obj.names[i].removeprefix(".text.").removeprefix("unlikely."))
    build = dict(unit=u, section_index=i, symbol=symbol, fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency="rust-core", builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def rebuild(args, tmp):
    e = load(args)
    constants(e)
    jump = tables(e)
    rows, covered, layout, data, joined = [], [], [], bytearray(), bytearray()
    for u, i in JOBS:
        va = e.placed[u, i]
        end = e.frames[va]["end"]
        size = end-va
        row, code = link(e, u, i)
        layout.append(dict(start=va, end=end, offset=len(joined)))
        joined.extend(code)
        old = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if old:
            r, = old
            require(r["start"] == va and r["end"] == end and
                    r["target_body_sha256"] == row["sha256"], "registry extent")
            before = r["source"]["body_sha256"]
            row.update(id=r["id"], length=size, component=r["component"], dependency=r["dependency"],
                       prior_sha256=before)
            if before == row["sha256"]:
                require(u == O and i in (3, 5), "reference formatters")
                row.update(status="previously_covered", offset=va-FIRST)
                covered.append(row)
                continue
            require(before == row["unlinked_sha256"], "original unlinked section")
            row.update(status="upgrade")
        else:
            require((u, i) == (O, 7) and "Display" in row["builds"][0]["symbol"], "new Display shim")
            row.update(id=f"node115-oid-display-{va:x}", end=end, status="new")
        row["offset"] = len(data)
        data.extend(code)
        rows.append(row)
    require(len(rows) == 8 and len(covered) == 2, "complete const cohort")
    # The previous assertion shims are packed immediately after try_next
    # with no alignment gap. Re-use their checked source image here.
    proof = json.loads(db.checked(FLOAT/"linked-comparison.json", REPORT))
    tail = db.checked(FLOAT/"linked-text.bin", proof["text_sha256"])
    require(len(tail) == STOP-SPLIT and layout[-1]["end"] == SPLIT, "adjacent libcore image")
    tail_starts = sorted(x for x in e.frames if SPLIT <= x < STOP)
    require(tail_starts == sorted(r["start"] for r in proof["records"]+proof["previously_covered"]),
            "libcore unwind coverage")
    head_bytes = len(joined)
    joined.extend(tail[:ALIGNED-SPLIT])
    layout[-1]["end"] = ALIGNED
    prefix = base.codec.uw.z.align_text(tmp, layout, joined, FIRST)
    text = prefix+tail[ALIGNED-SPLIT:]
    require(len(prefix) == ALIGNED-FIRST and text[SPLIT-FIRST:] == tail and
            text == e.text[FIRST-e.base:STOP-e.base], "aligned image")
    runs = [dict(first=FIRST, stop=STOP, methods=len(layout)+len(tail_starts), offset=0, bytes=len(text),
                 padding=SPLIT-FIRST-head_bytes+proof["runs"][0]["padding"], sha256=digest(text))]
    report = e.report
    report.update(helpers=e.helpers, records=rows, previously_covered=covered, runs=runs,
                  head_bytes=head_bytes, head_padding=SPLIT-FIRST-head_bytes, tail_methods=len(tail_starts),
                  code_bytes=len(data), code_sha256=digest(data), text_sha256=digest(text))
    return {"linked-jump.bin": jump, "linked-code.bin": data, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate"):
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
