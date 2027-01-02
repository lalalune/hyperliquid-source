"""Link three Rust stable quicksort monomorphizations in Linux x86-64 node 115."""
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
CODECS = HERE.parent/"RE-002-node115-const-codecs-link"
SCRIPT = CODECS/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "9dd4b829e4bab4c7aed7682bb62e0d2c2973ef96f043bcd2eeceda30af7d3cbc":
    raise ValueError("changed codec proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
LOCK = "d078de2fbbd0f822e04e02048316ad026a2a2a7ffcb9c7145636f7cb4ff7ef48"
REPORT = "d4b34f10fc310f044466bbec8e7fbb258be43b26e75350103e3dc2688c135f72"
U, H = "clap-15", prior.H
DRIFT, FIRST, SPLIT, STOP = 0x1677380, 0x1678860, prior.FIRST, prior.STOP
JOBS = [44, 47, 50]


def load(args):
    e = prior.load(args)
    prior.constants(e)
    prior.tables(e)
    d = args.clap_dir
    root = d.parents[2]
    db.checked(root/"Cargo.toml", "ac4a46d979aec9982b588a83f50652fd50821d4c1f06bd9804baac12537eff34")
    db.checked(root/"src/main.rs", "046dd933532553e0b7fb576b6537f526574b0f6d3917039a9d254cec08913092")
    lock = tomllib.loads(db.checked(root/"Cargo.lock", LOCK).decode())
    pkg, = [p for p in lock["package"] if p["name"] == "clap"]
    require(pkg["version"] == "2.34.0", "clap release")
    raw = db.checked(args.crate.parent/"clap-2.34.0.crate", pkg["checksum"])
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        require(tar.extractfile("clap-2.34.0/LICENSE-MIT").read() == (HERE/"clap-LICENSE-MIT").read_bytes(),
                "upstream license")
        commit = json.loads(tar.extractfile("clap-2.34.0/.cargo_vcs_info.json").read())["git"]["sha1"]
    path, = sorted(d.glob("w5_*.clap-*-cgu.15.rcgu.o.rcgu.o"))
    e.objects[U] = db.Object(path.read_bytes())
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=LOCK, clap_sha256=digest(raw), commit=commit, codecs_sha256=REPORT,
                    alternatives=[], locations=[], placements=[], literals=[])
    e.helpers, e.alts = {}, {}
    return e


def placement(e):
    obj = e.objects[U]
    # The compilation unit is a single sort family. Constrain the
    # helpers to the aligned pivot, smallsort and drift groups.
    def place(i, low, high, expected, label):
        choices = [x for x in base.options(e, U, i) if low <= x < high]
        require(label in obj.names[i] and choices == expected and obj.sec[i][8] == 16, "sort helper "+str(i))
        e.report["placements"].append([i, low, high, choices])
        return choices

    for i, va, label in ((7, 0x1676390, "median3_rec"), (9, 0x1676190, "median3_rec"),
                         (18, 0x16764f0, "sort4_stable"), (22, 0x1676850, "sort8_stable")):
        e.placed[U, i], = place(i, 0x1676180, DRIFT, [va], label)
    # CGU15 emits one quartet of GOT references for each of its
    # three retained drift sections and each quicksort recurses once.
    # Operand bytes at all six functions are excluded from placement.
    qs = sorted(x for x in e.frames if FIRST <= x < SPLIT)
    drift = sorted(x for x in e.frames if DRIFT <= x < FIRST)
    require(len(qs) == len(drift) == 3, "two complete groups")
    for segment, next_ in ((qs, SPLIT), (drift, FIRST)):
        require([(e.frames[x]["end"]+15)&-16 for x in segment] == segment[1:]+[next_], "aligned group")
    for i, va in zip(JOBS, qs):
        place(i, FIRST, SPLIT, [qs[1]] if i == 47 else qs[::2], "quicksort9quicksort")
        e.placed[U, i] = va
    require(obj.data(44) == obj.data(50) and obj.data(38) == obj.data(40), "same raw code")
    for i in (36, 38, 40):
        place(i, DRIFT, FIRST, [drift[2]] if i == 36 else drift[:2], "drift4sort")
    # Derive encounter order from GOT slots, which do not follow the
    # address order of the quicksort implementations. Require adjacent
    # preceding driftsort_main and following const-hex/const-oid slots.
    slots = sorted(slot for x in qs for slot in e.slots[x])
    require(slots == list(range(slots[0], slots[0]+24, 8)), "three recursive slots")
    group = [[p, e.relative[p]] for p in range(slots[0]-24, slots[0]+48, 8)]
    for _, va in group[:3]:
        require("driftsort_main" in e.old[va]["label"], "preceding drift wrappers")
    require([v for _, v in group[6:]] == [e.placed[H, 6], e.placed[H, 12], e.placed[prior.O, 15]],
            "adjacent codec slots")
    links = {}
    for i in JOBS:
        rel = obj.relocations(i)
        drift_section, = [j for _, k, (_, _, j, _), _ in rel if k == 4 and j in (36, 38, 40)]
        require([k for _, k, (_, _, j, _), _ in rel if j == i] == [9], "recursive GOT call")
        refs = [p for p, k, (_, _, j, _), _ in obj.relocations(drift_section) if k == 9 and j == i]
        require(len(refs) == 4, "four incoming references")
        slot, = e.slots[e.placed[U, i]]
        e.placed[U, drift_section] = drift[slots.index(slot)]
        links[i] = [slot, drift_section, e.placed[U, drift_section], refs]
    require(e.placed[U, 36] == drift[2] and [e.relative[p] for p in slots] != qs, "distinctive slot order")
    e.alts[drift[0]], e.alts[drift[1]] = [drift[1]], [drift[0]]
    for slot in slots:
        e.alts[slot] = [p for p in slots if p != slot]
    e.report["got"] = dict(group=group, links=links)


def constants(e):
    obj = e.objects[U]
    message = obj.data(56)
    avx = e.objects[H].data(8)
    require(obj.sec[56][8] == 1 and e.objects[H].sec[8][8] == 2 and len(message)%2, "adjacent alignment")
    addr = base.literal(e, message+b"\0"+avx)
    require(addr+len(message)+1 == e.data[H, 8], "adjacent AVX constants")
    e.data[U, 56] = addr
    e.alts[addr] = [e.rb+m.start() for m in re.finditer(re.escape(message), e.ro) if e.rb+m.start() != addr]
    for i, delta in ((58, 48), (60, 24)):
        pos = e.data[H, 17]-delta
        ray.location(e, U, i, pos)
        e.alts[pos] = [x for x in e.report["locations"][-1][-1] if x != pos]


def rebuild(args, tmp):
    e = load(args)
    placement(e)
    constants(e)
    rows, layout, data = [], [], bytearray()
    for i in JOBS:
        va = e.placed[U, i]
        row, linked = prior.link(e, U, i)
        end = e.frames[va]["end"]
        old, = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        require(old["start"] == va and old["end"] == end and old["target_body_sha256"] == row["sha256"] and
                old["source"]["body_sha256"] == row["unlinked_sha256"] and old["dependency"] == "rust-core",
                "preserve previous ID and body")
        row.update(id=old["id"], length=end-va, component=old["component"], prior_sha256=row["unlinked_sha256"],
                   offset=len(data), status="upgrade")
        layout.append(dict(start=va, end=end, offset=len(data)))
        data.extend(linked)
        rows.append(row)
    prefix = base.codec.uw.z.align_text(tmp, layout, data, FIRST)
    proof = json.loads(db.checked(CODECS/"linked-comparison.json", REPORT))
    tail = db.checked(CODECS/"linked-text.bin", proof["text_sha256"])
    require(len(tail) == STOP-SPLIT and len(prefix) == SPLIT-FIRST, "source ranges")
    text = prefix+tail
    require(text == e.text[FIRST-e.base:STOP-e.base], "complete run")
    n = sum(FIRST <= x < STOP for x in e.frames)
    require(n == len(rows)+proof["runs"][0]["methods"], "unwind count")
    runs = [dict(first=FIRST, stop=STOP, methods=n, offset=0, bytes=len(text),
                 padding=len(prefix)-len(data)+proof["runs"][0]["padding"], sha256=digest(text))]
    report = e.report
    report.update(helpers=e.helpers, records=rows, runs=runs, tail_methods=n-len(rows),
                  code_bytes=len(data), code_sha256=digest(data), text_sha256=digest(text))
    return {"linked-code.bin": data, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate", "clap-dir"):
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
