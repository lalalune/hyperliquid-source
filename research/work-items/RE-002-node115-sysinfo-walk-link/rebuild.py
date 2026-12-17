"""Rebuild sysinfo Linux utility, network enumeration and sorting code for node 115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
JOBS = HERE.parent/"RE-002-node115-sysinfo-jobs-link"
SCRIPT = JOBS/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "fb5c3882062440defafd10a6645974a95f65bd5b3b4294648cad6b34bd2121e2":
    raise ValueError("changed job proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
bridge = prior.prior
pool = bridge.prior
system = pool.prior.prior
PREFIX = "ba3a868139b1f6c5eb417bbcfc3fd1cdea9e5f9b07abbf8ac1a0069633e3fce3"
FIRST, STOP = 0x5ccc1f0, 0x5ccfd60
A, B = "bridge-12", "bridge-13"
GROUPS = ((A, (3, 7, 11, 13, 16, 18, 23, 25, 30, 32, 37, 40, 42, 44)),
          (B, (6, 12, 14, 16, 18, 21, 23, 28, 31, 34, 37, 40, 42, 45, 49, 52, 55, 58, 66, 63, 69, 77, 82, 85, 88)))
SECTIONS = [(u, i) for u, indices in GROUPS for i in indices]
AUX = ((A, 23), (B, 14), (B, 16), (B, 18))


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
        opts = pool.fixed(e, u, i, FIRST, STOP)
        require(cursor in opts and e.placed.setdefault((u, i), cursor) == cursor, "section "+hex(cursor))
        e.alts[cursor] = [x for x in opts if x != cursor]
        cursor = (e.frames[cursor]["end"]+15)&-16
    require(cursor == STOP and sorted(x for x in e.frames if FIRST <= x < STOP) ==
            [e.placed[key] for key in SECTIONS], "all utility FDEs")
    e.system_proof = json.loads(db.checked(system.HERE/"linked-comparison.json", pool.prior.PREFIX))
    e.existing = {}
    for key, other in zip(AUX, system.AUX):
        pos = e.placed[key]
        row, = [x for x in e.system_proof["records"] if x["start"] == pos]
        require(pos == e.placed[other] and digest(e.objects[key[0]].data(key[1])) == row["unlinked_sha256"]
                and digest(base.expected(e, pos)) == row["sha256"], "supplementary method")
        e.existing[pos] = row
    return e


def helpers(e):
    for u, i, former, j in (("bridge-07", 38, "pool-07", 38), ("bridge-06", 8, "sysinfo-06", 8),
                            ("bridge-02", 35, "sysinfo-02", 35)):
        opts = base.options(e, u, i)
        dest = e.placed[former, j]
        require(dest in opts and e.objects[u].data(i) == e.objects[former].data(j), "prior drop")
        e.placed[u, i] = dest
        e.alts[dest] = [x for x in opts if x != dest]
        e.report["placements"].append([u, i, dest, opts])
    u, i = "bridge-14", 23
    opts = base.options(e, u, i)
    dest, = [x for x in opts if STOP <= x < 0x5cd0030]
    e.placed[u, i] = dest
    e.alts[dest] = [x for x in opts if x != dest]
    e.report["placements"].append([u, i, dest, opts])
    obj = e.objects["bridge-03"]
    raw = obj.data(69)
    (p, k, (_, _, j, v), add), = obj.relocations(69)
    require((p, k, j, v+add) == (16, 1, 3, 0) and obj.data(3) == e.objects["sysinfo-03"].data(3),
            "remaining files initializer")
    dest = e.placed["sysinfo-03", 3]
    sec = e.elf.get_section_by_name(".data")
    data, addr = sec.data(), sec["sh_addr"]
    pos, = [x-p for x, target in e.relative.items() if target == dest and x-p >= addr and
            data[x-p-addr:x-p-addr+len(raw)] == raw]
    require(len(raw) == 24 and not any(x in e.relative for x in range(pos, pos+16)), "remaining files static")
    e.data["bridge-03", 69] = pos
    e.report["tables"].append(["bridge-03", 69, pos, digest(raw), [[16, dest]]])
    checksum = "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0"
    native = json.loads(db.checked(HERE.parent/"RE-002-node115-jemalloc-source-link/linked-comparison.json", checksum))
    calloc, = [row for row in native["records"] if row["builds"][0]["symbol"] == "_rjem_calloc"]
    va = calloc["start"]
    require(calloc["sha256"] == digest(base.expected(e, va)), "named allocator body")
    slot, = e.slots[va]
    e.special["_rjem_calloc"] = slot
    e.helpers["calloc"] = dict(id=calloc["id"], sha256=calloc["sha256"], proof=checksum, va=va, slot=slot)
    proof = e.rayon["crossbeam"]
    e.data[ray.EP, 43] = proof["collector"]
    e.alts[proof["collector"]] = [x for x in proof["addresses"] if x != proof["collector"]]
    e.helpers["collector"] = dict(proof=pool.RAYON, address=proof["collector"])


def data(e):
    helpers(e)
    pos = e.data["bridge-11", 110]+24
    for u, indices in ((A, (51, 53, 56, 58, 61, 64, 66, 70)), (B, (96, 106, 108))):
        for i in indices:
            if (u, i) == (A, 56):
                raw = e.objects[A].data(i)
                e.data[A, i] = pos
                require(e.tables[pos-e.tb:pos-e.tb+24] == raw and
                        e.objects[A].relocations(i) == [(0, 1, ("", 3, 55, 0), 0)], "write error constant")
            else:
                ray.location(e, u, i, pos)
                e.alts[pos] = [x for x in e.report["locations"][-1][-1] if x != pos]
            pos += 24
    pos = e.data["jobs-11", 105]+len(e.objects["jobs-11"].data(105))
    table = (pos+3)&-4
    require(e.ro[pos-e.rb:table-e.rb] == bytes(table-pos), "read_until alignment")
    out = bytearray(system.jump(e, A, 9, 7, table))
    pos = table+len(out)
    for u, indices in ((A, (49, 55, 60, 63, 68, 69)), (B, (90, 91, 92, 93, 98, 99, 100, 102, 103, 104, 105))):
        for i in indices:
            word = e.objects[u].data(i)
            require(e.ro[pos-e.rb:pos-e.rb+len(word)] == word, "contiguous word")
            e.data[u, i] = pos
            e.report["literals"].append([u, i, pos, word.decode()])
            if i in (49, 60, 63, 68, 100):
                e.alts[pos] = [e.rb+h.start() for h in re.finditer(re.escape(word), e.ro) if e.rb+h.start() != pos]
            pos += len(word)
    require(e.relative[e.data[A, 56]] == e.data[A, 55], "relative write error pointer")
    e.report["tables"].append([A, 56, e.data[A, 56], digest(e.objects[A].data(56)), [[0, e.data[A, 55]]]])
    obj = e.objects[B]
    lo, hi = e.process["merged"]["lo"], e.process["merged"]["hi"]
    for i, v in ((94, 0), (101, 0), (101, 8)):
        width = obj.sec[i][9]
        word = obj.data(i)[v:v+width]
        opts = [e.rb+h.start() for h in re.finditer(re.escape(word), e.ro) if (e.rb+h.start())%width == 0]
        if i == 94:
            dest, = [x for x in opts if lo < x < hi]
        elif v == 8:
            omitted = base.literal(e, b"consensus_validator_non_tx_bytes")+len(b"consensus_validator_non_")
            require(omitted in opts, "embedded text suffix")
            dest, = [x for x in opts if x != omitted]
        else:
            dest, = opts
        e.extra[B, i, v] = dest
        e.alts[dest] = [x for x in opts if x != dest]
        e.report["merged"].append([i, v, width, word.hex(), dest, opts])
    table = (pos+7)&-8
    lengths = obj.data(115)
    require(e.ro[pos-e.rb:table-e.rb] == bytes(table-pos) and e.ro[table-e.rb:table-e.rb+40] == lengths and
            lengths == struct.pack("<5Q", *(len(obj.data(i)) for i in range(90, 95))), "error lengths")
    e.data[B, 115] = table
    out.extend(lengths)
    table += 40
    raw = obj.data(116)
    fields = []
    for p, k, (_, _, i, v), add in obj.relocations(116):
        require((p, k, v, add) == (4*(i-90), 2, 0, p) and i == 90+len(fields), "error target")
        fields.append((p, e.extra[B, 94, 0] if i == 94 else e.data[B, i], add))
    linked = db.prior.apply_pc32(raw, table, fields)
    require(len(raw) == 20 and linked == e.ro[table-e.rb:table-e.rb+20], "error names")
    controls = []
    for n, (p, dest, add) in enumerate(fields):
        trial = fields.copy()
        trial[n] = p, dest+1, add
        wrong = db.prior.apply_pc32(raw, table, trial)
        require(wrong != linked, "shifted name")
        controls.append(digest(wrong))
    e.data[B, 116] = table
    e.report["switches"].append(dict(unit=B, section=116, first=table, fields=fields,
                                     controls=controls, sha256=digest(linked)))
    out.extend(linked)
    return out


def link(e, u, i):
    if (u, i) == (B, 16):
        va = e.placed[u, i]
        row = e.existing[va]
        body = db.checked(system.HERE/"linked-code.bin", e.system_proof["code_sha256"])
        code = body[row["offset"]:row["offset"]+len(e.objects[u].data(i))]
        require(digest(code) == row["sha256"] and code == base.expected(e, va), "prior KEYS body")
        return row.copy(), code
    row, body = bridge.link(e, u, i)
    if (u, i) in ((A, 3), (A, 18)):
        row["dependency"] = "rust-std"
    elif (u, i) == (B, 12):
        row["dependency"] = "rust-core"
    return row, body


def rebuild(args, tmp):
    e = load(args)
    tables = data(e)
    proof = json.loads(db.checked(JOBS/"linked-comparison.json", PREFIX))
    prefix, = proof["runs"]
    previous = db.checked(JOBS/"linked-text.bin", proof["text_sha256"])
    start = prefix["first"]
    require(start == 0x5caca20 and prefix["stop"] == FIRST and len(previous) == FIRST-start,
            "adjacent job image")
    rows, covered, layout, code, joined = [], [], [], bytearray(), bytearray()
    for u, i in SECTIONS:
        row, body = link(e, u, i)
        va = row["start"]
        end = e.frames[va]["end"]
        layout.append(dict(start=va, end=end, offset=len(joined)))
        joined.extend(body)
        old = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if va in e.existing:
            r = e.existing[va]
            require(not old and r["start"] == va and r["end"] == end and r["sha256"] == row["sha256"],
                    "earlier system match")
            row.pop("end", None)
            row.update(id=r["id"], length=len(body), component=r["component"], dependency=r["dependency"],
                       prior_sha256=r["sha256"], status="previously_covered", offset=va-start)
            covered.append(row)
            continue
        if old:
            r, = old
            require(r["start"] == va and r["end"] == end and
                    r["target_body_sha256"] == row["sha256"], "registry extent")
            before = r["source"]["body_sha256"]
            row.update(id=r["id"], length=len(body), component=r["component"], dependency=r["dependency"],
                       prior_sha256=before)
            if before == row["sha256"]:
                require((u, i) in ((A, 25), (A, 37), (B, 28), (B, 52)), "prior match")
                row.update(status="previously_covered", offset=va-start)
                covered.append(row)
                continue
            require(before == row["unlinked_sha256"], "unlinked source section")
            row.update(status="upgrade")
        else:
            row.update(id=f"node115-sysinfo-walk-{va:x}", end=end, status="new")
        row["offset"] = len(code)
        code.extend(body)
        rows.append(row)
    require(len(rows) == 31 and len(covered) == 8, "utility cohort")
    local = base.codec.uw.z.align_text(tmp, layout, joined, FIRST)
    require(len(local) == STOP-FIRST and local == e.text[FIRST-e.base:STOP-e.base], "aligned utility image")
    text = previous+local
    methods = [v for v in e.frames if start <= v < STOP]
    require(len(methods) == prefix["methods"]+len(SECTIONS) and text == e.text[start-e.base:STOP-e.base],
            "unmasked contiguous image")
    padding = len(text)-sum(e.frames[v]["end"]-v for v in methods)
    runs = [dict(first=start, stop=STOP, methods=len(methods), offset=0, bytes=len(text),
                 padding=padding, sha256=digest(text))]
    e.report.update(helpers=e.helpers, records=rows, previously_covered=covered, runs=runs,
                    prefix_sha256=PREFIX, system_sha256=pool.prior.PREFIX, code_bytes=len(code), code_sha256=digest(code),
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
