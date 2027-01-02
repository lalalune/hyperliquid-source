"""Rebuild the remaining Rayon join and callback bodies with native TLS models."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BRIDGE = HERE.parent/"RE-002-node115-sysinfo-bridge-link"
SCRIPT = BRIDGE/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "e58dd67bf1b4b5be8c72508bd72c90b5147e0cb80f19965e83d72a3f91726a53":
    raise ValueError("changed bridge proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
PREFIX = "83bba6102f425938ad0e270d4e1c60df896386b224e0a9720f8de195c7cc6c03"
LOCK = "a2d1e28cd17a84e8b9dfb83dc0a4837909d7b56c148acc3f24fbf267c53f6e9d"
FIRST, STOP = 0x5cca3c0, 0x5ccc1f0
A = "jobs-11"
SECTIONS = (28, 31, 38, 40, 43, 50, 53, 58, 61, 67, 70, 85, 79, 73, 82, 76)
MODELS = (28, 31, 70, 73, 76, 79, 82, 85)


def load(args):
    e = prior.load(args)
    prior.data(e)
    e.bridge = e.report
    e.helpers_old = json.loads(db.checked(prior.POOL/"linked-comparison.json", prior.PREFIX))["helpers"]["uncredited_callbacks"]
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=e.bridge["registry_sha256"],
                    earlier_registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=LOCK, earlier_lock_sha256=prior.LOCK, archive=e.cpu["archive"], alternatives=[],
                    locations=[], tables=[], literals=[], placements=[], models=[], tls_controls=[])
    e.helpers, e.alts = {}, {}
    def packages(path, checksum):
        lock = tomllib.loads(db.checked(path/"probe/Cargo.lock", checksum).decode())
        return [x for x in lock["package"] if "source" in x]
    require(packages(HERE, LOCK) == packages(BRIDGE, prior.LOCK), "same complete dependency graph")
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    path, = sorted(d.glob("systemjobs.sysinfo-*-cgu.11.rcgu.o.rcgu.o"))
    obj = e.objects[A] = db.Object(path.read_bytes())
    cursor = FIRST
    for i in SECTIONS:
        raw = obj.data(i)
        require(e.frames[cursor]["end"]-cursor == len(raw), "complete FDE extent "+hex(cursor))
        e.placed[A, i] = cursor
        if i in MODELS:
            opts = [x for x in e.by_length[len(raw)] if FIRST <= x < STOP]
        else:
            opts = base.options(e, A, i)
        require(cursor in opts, "section placement")
        e.alts[cursor] = [x for x in opts if x != cursor]
        cursor = (e.frames[cursor]["end"]+15)&-16
    require(cursor == STOP and sorted(x for x in e.frames if FIRST <= x < STOP) ==
            [e.placed[A, i] for i in SECTIONS], "all callback FDEs")
    return e


def data(e):
    obj = e.objects[A]
    for i in (7, 10, 13, 16, 21):
        require(obj.data(i) == e.objects[prior.D].data(i), "preceding StackJob helpers")
        e.placed[A, i] = e.placed[prior.D, i]
    for i in (92, 94, 96, 99, 101, 106, 108, 110):
        pos = e.data[prior.prior.E, {92:107, 94:109, 96:111, 99:114, 101:116}[i]] if i < 106 else e.data[prior.D, i]
        ray.location(e, A, i, pos)
        e.alts[pos] = [x for x in e.report["locations"][-1][-1] if x != pos]
    for i, j in ((90, 106), (98, 113), (105, 120)):
        require(obj.data(i) == e.objects[prior.prior.E].data(j), "earlier pool literal")
        _, _, word, pos, opts = next(row for row in e.pool["literals"] if row[:2] == [prior.prior.E, j])
        e.data[A, i] = pos
        e.alts[pos] = [x for x in opts if x != pos]
        e.report["literals"].append([A, i, word, pos, opts])
    pos = e.data[A, 101]+24
    raw = obj.data(103)
    require(pos+len(raw) == e.data[A, 106] and raw == e.tables[pos-e.tb:pos-e.tb+len(raw)], "poison vtable")
    refs = []
    for p, k, (s, _, j, v), add in obj.relocations(103):
        require(k == 1 and v+add == 0, "table member")
        if j:
            require(j == 38, "mutex guard destructor")
            dest = e.placed[A, j]
        else:
            u, t, local = e.definitions[s]
            require(local == 0 and "PoisonError" in s, "formatter")
            dest, = prior.prior.fixed(e, u, t, STOP, 0x5cd5000)
        require(e.relative[pos+p] == dest, "vtable destination")
        refs.append([p, dest])
    require(sorted(x-pos for x in e.relative if pos <= x < pos+len(raw)) == [0, 24], "vtable extent")
    e.data[A, 103] = pos
    e.report["tables"].append([A, 103, pos, digest(raw), refs])
    execute = [e.placed[A, i] for i in MODELS if i >= 70]
    e.report["earlier_roles"] = []
    for old, i in ((78, 70), (81, 76), (84, 73), (87, 85), (90, 79), (93, 82)):
        helper, = [r for r in e.helpers_old if r["section_index"] == old]
        require(helper["unlinked_sha256"] == digest(e.objects[prior.D].data(i)) and
                helper["address"] == e.placed[A, i], "independently placed callback")
        e.report["earlier_roles"].append([old, i, helper["address"], helper["unlinked_sha256"]])

    for x in execute:
        e.alts[x] = sorted(y for y in execute if y != x)


def tls(e, tmp):
    ray.tls(e, tmp)
    info = e.report["tls"]
    require(info == e.rayon["tls"], "Rayon TLS replay")
    seg, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    start, stop, align = geometry = [seg[k] for k in ("p_filesz", "p_memsz", "p_align")]
    obj = e.objects[A]
    content, rels = bytearray(), []
    e.tls_fields, e.relaxed = {}, {}
    spans = []
    for i in MODELS:
        raw, original = obj.data(i), e.objects[prior.D].data(i)
        rows = []
        ops = obj.relocations(i)
        for n, (p, k, (s, _, j, v), add) in enumerate(ops):
            if k in (19, 20):
                q, kind, (sym, _, _, _), delta = ops[n+1]
                require((q-p, kind, sym, delta) == (8 if k == 19 else 5, 4, "__tls_get_addr", -4),
                        "TLS pair")
            if k in (19, 20, 21):
                key = (ray.A, 127, 0) if k == 19 else ("std-0", 1252, 0)
                require(e.definitions[s] == key, "independent TLS witness")
                name = "worker" if k == 19 else "panic"
            elif s == "__tls_get_addr":
                require(k == 4 and n and ops[n-1][1] in (19, 20), "TLS call")
                name = s
            else:
                continue
            kind = {19:"TLSGD", 20:"TLSLD", 21:"DTPOFF32", 4:"PLT32"}[k]
            rels.append(f".reloc _start+{len(content)+p},R_X86_64_{kind},{name}{add:+d}")
            rows.append([p, k, name, add])
        require([k for _, k, _, _ in rows] in ([20, 4, 21, 21], [19, 4, 20, 4, 21, 21]), "TLS operations")
        spans.append((i, len(content), len(raw)))
        content.extend(raw)
        e.tls_fields[i] = rows
        e.relaxed[i] = {}
        earlier = e.objects[prior.D].relocations(i)
        runs = list(zip([0]+[p+4 for p, k, s, add in earlier],
                        [p-3 if k == 22 else p for p, k, s, add in earlier]+[len(original)]))
        target = base.expected(e, e.placed[A, i])
        mismatch = None if len(raw) != len(original) else sum(original[n] != target[n]
                                                              for a, b in runs for n in range(a, b))
        require(mismatch is None or mismatch > 0, "earlier model control")
        e.report["models"].append(dict(section=i, bytes=len(raw), source_sha256=digest(raw),
                                       earlier_fixed_differences=mismatch,
                                       earlier_bytes=len(original), earlier_sha256=digest(original), fields=rows,
                                       earlier_matches=original == base.expected(e, e.placed[A, i])))
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
        "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    (tmp/"input").write_bytes(content)
    for dw, dp in ((0, 0), (8, 0), (0, 8)):
        w, p = info["worker"]+dw, info["panic"]+dp
        asm = f"""
.section .tdata,"awT",@progbits
.balign {align}
.zero {start}
.section .tbss,"awT",@nobits
.zero {w-start}
.type worker,@tls_object
worker:
.zero {p-w}
.type panic,@tls_object
panic:
.zero {stop-p}
.text
.globl _start
_start:
.incbin "input"
"""+"\n".join(rels)+"""
.globl __tls_get_addr
__tls_get_addr:
ret
"""
        subprocess.run(["as", "--64", "-o", "tls.o"], input=asm, text=True, cwd=tmp, check=True)
        subprocess.run([linker, "-flavor", "gnu", "-pie", "tls.o", "-o", "linked"], cwd=tmp, check=True)
        elf = ELFFile(io.BytesIO((tmp/"linked").read_bytes()))
        other, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
        require([other[k] for k in ("p_filesz", "p_memsz", "p_align")] == geometry, "original TLS geometry")
        out = elf.get_section_by_name(".text").data()
        require(len(out) == len(content)+1, "TLS output length")
        for i, a, size in spans:
            src = obj.data(i)
            linked = out[a:a+size]
            ranges = [(q-4, q+12) if k == 19 else (q-3, q+9) if k == 20 else (q, q+4)
                      for q, k, _, _ in e.tls_fields[i] if k != 4]
            require(all(x == y or any(l <= n < r for l, r in ranges)
                        for n, (x, y) in enumerate(zip(src, linked))), "changes confined to TLS")
            for q, k, name, add in e.tls_fields[i]:
                if k == 21:
                    require(struct.unpack_from("<i", linked, q)[0] == p-stop+add, "DTPOFF32")
                if k == 19:
                    require(struct.unpack_from("<i", linked, q+8)[0] == w-stop, "worker offset")
            e.relaxed[i][dw, dp] = linked


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    template = e.relaxed[i][0, 0] if i in MODELS else raw
    fields = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        if k in (19, 20, 21) or s == "__tls_get_addr":
            continue
        key = (u, j, v) if j else e.definitions.get(s)
        if key in e.extra:
            require(k == 2, "merged word")
            dest = e.extra[key]
        elif s in e.special:
            require(k == 9, "GOT reference")
            dest = e.special[s]
        else:
            require(k in (2, 4, 9), "source field")
            dest = base.address(e, u, s, j, v, k)
        fields.append([p, k, base.url.symbol(s or obj.names[j]), dest, add])
    linked = ray.apply(e, template, va, fields)
    require(linked == base.expected(e, va), "complete FDE "+hex(va))
    controls = []
    require(fields, "other fields")
    if i in MODELS:
        for (dw, dp), candidate in e.relaxed[i].items():
            if not dw and not dp:
                continue
            wrong = ray.apply(e, candidate, va, fields)
            if dw and all(k != 19 for p, k, name, add in e.tls_fields[i]):
                require(wrong == linked, "worker-independent result")
                continue
            require(wrong != linked, "shifted TLS destination")
            e.report["tls_controls"].append([va, dw, dp, digest(wrong)])
    for n, (p, _, _, _, _) in enumerate(fields):
        trial = [f.copy() for f in fields]
        trial[n][3] += 1
        wrong = ray.apply(e, template, va, trial)
        require(wrong != linked, "shifted field")
        controls.append([p, digest(wrong)])
    for selected in sorted({f[3] for f in fields}):
        for other in e.alts.get(selected, []):
            trial = [[p, k, s, other if d == selected else d, add] for p, k, s, d, add in fields]
            wrong = ray.apply(e, template, va, trial)
            require(wrong != linked, "alternate placement")
            e.report["alternatives"].append([va, selected, other, digest(wrong)])
    build = dict(unit=u, section_index=i, symbol=base.url.symbol(obj.names[i][6:]), fields=fields, controls=controls,
                 control_offset=controls[0][0], control_sha256=controls[0][1])
    if i in MODELS:
        build["relaxed_sha256"] = digest(template)
        build["tls_fields"] = e.tls_fields[i]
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
    proof = json.loads(db.checked(BRIDGE/"linked-comparison.json", PREFIX))
    prefix, = proof["runs"]
    previous = db.checked(BRIDGE/"linked-text.bin", proof["text_sha256"])
    start, stop = prefix["first"], STOP
    require(start == 0x5caca20 and prefix["stop"] == FIRST and len(previous) == FIRST-start,
            "adjacent bridge image")
    rows, covered, layout, code, joined = [], [], [], bytearray(), bytearray()
    for i in SECTIONS:
        u = A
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
            require(i == 67 and before == row["unlinked_sha256"], "earlier SpinLatch")
            row.update(status="upgrade")
        else:
            row.update(id=f"node115-sysinfo-jobs-{va:x}", end=end, status="new")
        row["offset"] = len(code)
        code.extend(body)
        rows.append(row)
    require(len(rows) == 16 and not covered, "Rayon jobs")
    local = base.codec.uw.z.align_text(tmp, layout, joined, FIRST)
    require(len(local) == STOP-FIRST and local == e.text[FIRST-e.base:STOP-e.base], "aligned jobs image")
    text = previous+local
    methods = [v for v in e.frames if start <= v < stop]
    require(len(methods) == prefix["methods"]+len(SECTIONS) and
            text == e.text[start-e.base:stop-e.base], "unmasked contiguous image")
    padding = len(text)-sum(e.frames[v]["end"]-v for v in methods)
    runs = [dict(first=start, stop=stop, methods=len(methods), offset=0, bytes=len(text),
                 padding=padding, sha256=digest(text))]
    e.report.update(helpers=e.helpers, records=rows, previously_covered=covered, runs=runs,
                    prefix_sha256=PREFIX, rayon_sha256=prior.prior.RAYON, code_bytes=len(code), code_sha256=digest(code),
                    text_sha256=digest(text))
    return {"linked-code.bin": code, "linked-text.bin": text,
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
