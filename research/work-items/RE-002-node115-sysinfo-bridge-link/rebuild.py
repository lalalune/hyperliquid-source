"""Rebuild the sysinfo Rayon bridge, user records and Crossbeam unit for node 115."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tarfile
import tempfile
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
POOL = HERE.parent/"RE-002-node115-sysinfo-pool-link"
SCRIPT = POOL/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "b18b174f0a96770e34ff0880088229537f81e22fa4ec2cfc827a42f75c198a6c":
    raise ValueError("changed worker proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
PREFIX = "e4b0f7ef30d5a1c94e572b1d525d256f14796174719e7bfe098526f6203d7255"
LOCK = "8e8361cd9a0088ed03d145bd3748080df9be9cdc90d9dc8f578fdc81e77d4de4"
ONCE = "049dc005585094d9df121b2d41c8a1185424176db6524acdbf3a64b9dedb2a61"
EPOCH = "c93a9571d8e91fd5674f7fedef35f863d3e4f3371efe67a12de9e126e1027cf5"
DRIFT = "f55a636f10ddab66e97515825f610ff91e7d3a8f38eb8ec037f68b7a739e25d9"
FIRST, STOP = 0x5cc7520, 0x5cca3c0
A, B, C, D, T = ("bridge-"+f"{x:02}" for x in (8, 9, 10, 11, 7))
GROUPS = ((A, (42, 39, 48)), (B, (14, 11, 19, 22, 25, 28, 40, 41)),
          (C, (3, 7, 11, 14, 17, 19, 21, 23, 25, 35, 37)), (D, (7, 10, 21, 16, 13)))
JOBS = [(u, i) for u, indices in GROUPS for i in indices]


def load(args):
    e = prior.load(args)
    prior.data(e)
    e.pool = e.report
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=e.pool["registry_sha256"],
                    earlier_registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=LOCK, earlier_lock_sha256=prior.LOCK, archive=e.cpu["archive"], alternatives=[],
                    locations=[], tables=[], literals=[], placements=[], merged=[])
    e.helpers, e.alts = {}, {}
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    stem = "once_cell-1.21.4"
    pkg, = [p for p in lock["package"] if p["name"]+"-"+p["version"] == stem]
    raw = db.checked(args.crate.parent/(stem+".crate"), pkg["checksum"])
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        code = tar.extractfile(stem+"/src/lib.rs").read()
        e.paths[stem+"/src/lib.rs"] = code.splitlines()
        license = tomllib.loads(tar.extractfile(stem+"/Cargo.toml").read().decode())["package"]["license"]
        e.report["once_cell"] = dict(name=stem, sha256=digest(raw), license=license, source_sha256=digest(code))
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    paths = {"bridge-"+f"{n:02}": f"systembridge-*.sysinfo-*-cgu.{n:02}.rcgu.o.rcgu.o" for n in range(16)}
    paths["bridge-once"] = "systembridge-*.once_cell-*.rcgu.o.rcgu.o"
    for u, pattern in paths.items():
        path, = d.glob(pattern)
        obj = e.objects[u] = db.Object(path.read_bytes())
        for s, _, i, v in obj.syms:
            if s and i:
                e.definitions.setdefault(s, (u, i, v))
    cursor = FIRST
    for u, i in JOBS:
        opts = prior.fixed(e, u, i, FIRST, STOP)
        require(cursor in opts, "section candidate "+hex(cursor))
        e.placed[u, i] = cursor
        e.alts[cursor] = [x for x in opts if x != cursor]
        cursor = (e.frames[cursor]["end"]+15)&-16
    require(cursor == STOP and sorted(x for x in e.frames if FIRST <= x < STOP) ==
            [e.placed[key] for key in JOBS], "all bridge FDEs")
    return e


def helpers(e):
    for u, i in ((T, 6), (T, 13), (T, 24), ("bridge-12", 16), (D, 43), (D, 50)):
        dest, = prior.fixed(e, u, i, 0x5cc3500, 0x5cd2000)
        e.placed[u, i] = dest
        e.helpers[str((u, i))] = dict(start=dest, fixed_sha256=digest(e.objects[u].data(i)))
    for u, i, unit, j in (("bridge-02", 38, "sysinfo-02", 38), (A, 37, "sysinfo-08", 37)):
        opts = base.options(e, u, i)
        dest = e.placed[unit, j]
        require(dest in opts and e.objects[u].data(i) == e.objects[unit].data(j), "prior helper")
        e.placed[u, i] = dest
        e.alts[dest] = [x for x in opts if x != dest]
        e.helpers[str((u, i))] = dict(start=dest, alternatives=opts)
    # The helper's own relocations include TLSGD. Validate the entire
    # prior replay of that function before assigning its unique GOT slot.
    for packet, checksum, name, u, i in (("openssl-probe", ONCE, "initialize_or_wait", "bridge-once", 5),
                                         ("crossbeam-epoch", EPOCH, "no_op_call", "crossbeam_epoch-0", 21)):
        proof = json.loads(db.checked(HERE.parent/("RE-002-node115-"+packet+"-link/linked-comparison.json"), checksum))
        row, = [r for r in proof["records"] if name in r["builds"][0]["symbol"]]
        va = row["start"]
        require(digest(e.objects[u].data(i)) == row["unlinked_sha256"] and
                digest(base.expected(e, va)) == row["sha256"], "replayed helper "+name)
        e.placed[u, i] = va
        e.helpers[name] = dict(packet=checksum, id=row["id"], va=va, sha256=row["sha256"])


def data(e):
    helpers(e)
    for u, i, parent, j in ((T, 122, prior.A, 122), (B, 53, prior.C, 53), (B, 55, prior.C, 55),
                             ("bridge-14", 102, prior.E, 102), ("bridge-14", 104, prior.E, 104),
                             (D, 92, prior.E, 107), (D, 94, prior.E, 109)):
        ray.location(e, u, i, e.data[parent, j])
    for i in (40, 42, 44, 46, 48, 51):
        ray.location(e, C, i, e.data[prior.D, i])
    for i in (106, 108, 110):
        ray.location(e, D, i, e.data[prior.E, 116]+56+12*(i-106))
    for u, i, unit, j in ((T, 114, prior.A, 114), (C, 50, prior.D, 50),
                           (C, 55, prior.D, 55), (D, 90, prior.E, 106)):
        require(e.objects[u].data(i) == e.objects[unit].data(j), "identical literal")
        _, _, word, pos, opts = next(row for row in e.pool["literals"] if row[:2] == [unit, j])
        e.data[u, i] = pos
        e.alts[pos] = [x for x in opts if x != pos]
        e.report["literals"].append([u, i, word, pos, opts])
    for u, i in ((C, 53), ("crossbeam_epoch-0", 66)):
        obj = e.objects[u]
        raw = obj.data(i)
        refs = []
        for p, k, (_, _, j, v), add in obj.relocations(i):
            require(k == 1 and v+add == 0, "table member")
            refs.append([p, j, e.placed[u, j]])
        off, _, dest = refs[0]
        pos, = [x-off for x, target in e.relative.items() if target == dest and
                e.tables[x-off-e.tb:x-off-e.tb+len(raw)] == raw and
                all(e.relative.get(x-off+p) == d for p, _, d in refs)]
        require(sorted(x-pos for x in e.relative if pos <= x < pos+len(raw)) == sorted(p for p, _, d in refs),
                "complete relative table")
        e.data[u, i] = pos
        e.report["tables"].append([u, i, pos, digest(raw), refs])
    require(e.data[C, 53] == e.data[C, 51]+24, "once_cell vtable follows slice coordinate")
    ray.location(e, C, 56, e.data[C, 53]+40)
    require(e.data[C, 56]+24 == e.data[D, 92], "once_cell to job group")
    early = e.objects[prior.D].data(56)[16:]
    require(early != e.objects[C].data(56)[16:], "older source rejected")
    e.report["once_cell"]["earlier_coordinate_hex"] = early.hex()
    for u, i, path, line, col, ptr, addr, opts in e.report["locations"]:
        e.alts[addr] = [x for x in opts if x != addr]


def tls(e, tmp):
    ray.tls(e, tmp)
    info = e.report["tls"]
    require(info == e.rayon["tls"], "Rayon TLS geometry")
    seg, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    start, stop, align = geometry = [seg[k] for k in ("p_filesz", "p_memsz", "p_align")]
    proof = e.rayon["crossbeam"]
    destination, off = proof["collector"], proof["handle"]
    trials = db.checked(HERE.parent/"RE-002-node115-rayon-link/trial-hashes.bin", proof["array_sha256"])
    witnesses = []
    for test in proof["outcomes"]:
        va = test["va"]
        row, = [r for r in e.rayon["records"]+e.rayon["previously_covered"] if r["start"] == va]
        body = base.expected(e, va)
        run = trials[test["offset"]:test["offset"]+32*test["trials"]]
        fields = row["builds"][0]["fields"]
        matched, = [n for n in range(0, len(run), 32) if run[n:n+32] == sha256(body).digest()]
        options = proof["offsets"] if any(f[1] == 22 for f in fields) else [None]
        a, b = divmod(matched//32, len(options))
        require(test["match"] == [proof["addresses"][a], options[b]] and
                digest(body) == row["sha256"] and any(f[3] == destination for f in fields)
                and all(f[3] == off-stop for f in fields if f[1] == 22), "independent witness")
        witnesses.append([row["id"], va, row["sha256"], test["trials"], test["match"]])
    e.report["crossbeam"] = dict(collector=destination, handle=off, witnesses=witnesses,
                                  rayon_sha256=prior.RAYON, trials_sha256=proof["array_sha256"])
    e.data[ray.EP, 43] = destination
    e.offsets[ray.EP, 42] = off-stop
    e.alts[destination] = [x for x in proof["addresses"] if x != destination]
    e.alts[off-stop] = [x-stop for x in proof["offsets"] if x != off]
    words = set()
    for u, i in JOBS:
        obj = e.objects[u]
        for p, k, (sym, _, _, _), add in obj.relocations(i):
            if k == 22:
                require(e.definitions[sym] in ((ray.EP, 42, 0), (ray.A, 127, 0)) and add == -4, "worker TLS")
                words.add(obj.data(i)[p-3:p+4])
    words = sorted(words)
    require(words, "worker loads")
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
        "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    (tmp/"loads").write_bytes(b"".join(words))
    info["operations"] = []
    for off in (off, off+8, info["worker"], info["worker"]+8):
        asm = f"""
.section .tdata,"awT",@progbits
.balign {align}
.zero {start}
.section .tbss,"awT",@nobits
.zero {off-start}
.type state,@tls_object
state:
.zero {stop-off}
.text
.globl _start
_start:
.incbin "loads"
"""
        for n in range(len(words)):
            asm += f".reloc _start+{7*n+3},R_X86_64_GOTTPOFF,state-4\n"
        subprocess.run(["as", "--64", "-o", "tls.o"], input=asm, text=True, cwd=tmp, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
        out = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
        seg, = [s for s in out.iter_segments() if s["p_type"] == "PT_TLS"]
        require([seg[k] for k in ("p_filesz", "p_memsz", "p_align")] == geometry, "same TLS geometry")
        text = out.get_section_by_name(".text").data()
        for n, before in enumerate(words):
            after = text[7*n:7*n+7]
            require(e.relax.setdefault(before, after[:3]) == after[:3] and
                    after[3:] == struct.pack("<i", off-stop), "TLS relaxation")
            info["operations"].append([off, before.hex(), after.hex()])


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    fields = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        key = (u, j, v) if j else e.definitions.get(s)
        if k in (22, 23):
            require(key in ((ray.EP, 42, 0), (ray.A, 127, 0)), "worker offset")
            dest = e.offsets[key[:2]]
            e.alts.setdefault(dest, [dest-8, dest+8])
        elif key in e.extra:
            require(k == 2, "merged word")
            dest = e.extra[key]
        elif s in e.special:
            require(k == 9, "GOT reference")
            dest = e.special[s]
        else:
            require(k in (2, 4, 9), "source field")
            dest = base.address(e, u, s, j, v, k)
        fields.append([p, k, base.url.symbol(s or obj.names[j]), dest, add])
    linked = ray.apply(e, raw, va, fields)
    require(linked == base.expected(e, va), "complete FDE "+hex(va))
    controls = []
    if not fields:
        require((u, i) in ((A, 48), (B, 40)), "prior raw matches")
        controls.append([0, digest(bytes([raw[0]^1])+raw[1:])])
    for n, (p, _, _, _, _) in enumerate(fields):
        trial = [f.copy() for f in fields]
        trial[n][3] += 1
        wrong = ray.apply(e, raw, va, trial)
        require(wrong != linked, "shifted field")
        controls.append([p, digest(wrong)])
    for selected in sorted({f[3] for f in fields}):
        for other in e.alts.get(selected, []):
            trial = [[p, k, s, other if d == selected else d, add] for p, k, s, d, add in fields]
            wrong = ray.apply(e, raw, va, trial)
            require(wrong != linked, "alternate placement")
            e.report["alternatives"].append([va, selected, other, digest(wrong)])
    build = dict(unit=u, section_index=i, symbol=base.url.symbol(obj.names[i][6:]), fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    if not fields:
        build["mutation"] = "xor_first_byte"
    dep = "rust-core" if "4core" in build["symbol"][:12] else "vendored-crates"
    if "5alloc" in build["symbol"][:12]:
        dep = "rust-alloc"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def rebuild(args, tmp):
    e = load(args)
    data(e)
    tls(e, tmp)
    proof = json.loads(db.checked(POOL/"linked-comparison.json", PREFIX))
    prefix, = proof["runs"]
    previous = db.checked(POOL/"linked-text.bin", proof["text_sha256"])
    start, stop = prefix["first"], STOP
    require(start == 0x5caca20 and prefix["stop"] == FIRST and len(previous) == FIRST-start,
            "adjacent pool image")
    rows, covered, layout, code, joined = [], [], [], bytearray(), bytearray()
    for u, i in JOBS:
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
                require((u, i) in ((A, 48), (B, 19), (B, 40)), "prior match")
                row.update(status="previously_covered", offset=va-start)
                covered.append(row)
                continue
            if (u, i) == (B, 28):
                # The ledger stores a partially placed drift helper here.
                # Recheck all earlier bytes and the unchanged raw runs.
                source = r["source"]
                old_path = HERE.parent/"RE-002-node115-driftsort-fields/placed.bin"
                require(source["path"].endswith(str(old_path.relative_to(HERE.parent))) and
                        source["length"] == len(body), "driftsort source")
                pos = source["offset"]
                old = db.checked(old_path, DRIFT)[pos:pos+len(body)]
                raw = e.objects[u].data(i)
                changed = [p for p, (x, y) in enumerate(zip(raw, old)) if x != y]
                fields = row["builds"][0]["fields"]
                require(digest(old) == before and changed and
                        all(any(p <= j < p+4 for p, *_ in fields) for j in changed), "previous partial placements")
                e.report["drift"] = dict(placed_sha256=DRIFT, offset=pos, id=r["id"], changed=changed,
                                        partial_equal_bytes=sum(x == y for x, y in zip(body, old)))
            else:
                require(before == row["unlinked_sha256"], "unlinked source section")
            row.update(status="upgrade")
        else:
            row.update(id=f"node115-sysinfo-bridge-{va:x}", end=end, status="new")
        row["offset"] = len(code)
        code.extend(body)
        rows.append(row)
    require(len(rows) == 24 and len(covered) == 3, "bridge cohort")
    local = base.codec.uw.z.align_text(tmp, layout, joined, FIRST)
    require(len(local) == STOP-FIRST and local == e.text[FIRST-e.base:STOP-e.base], "aligned bridge image")
    text = previous+local
    methods = [v for v in e.frames if start <= v < stop]
    require(len(methods) == prefix["methods"]+len(JOBS) and
            text == e.text[start-e.base:stop-e.base], "unmasked contiguous image")
    padding = len(text)-sum(e.frames[v]["end"]-v for v in methods)
    runs = [dict(first=start, stop=stop, methods=len(methods), offset=0, bytes=len(text),
                 padding=padding, sha256=digest(text))]
    e.report.update(helpers=e.helpers, records=rows, previously_covered=covered, runs=runs,
                    prefix_sha256=PREFIX, rayon_sha256=prior.RAYON, code_bytes=len(code), code_sha256=digest(code),
                    text_sha256=digest(text))
    return {"linked-code.bin": code, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(e.report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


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
