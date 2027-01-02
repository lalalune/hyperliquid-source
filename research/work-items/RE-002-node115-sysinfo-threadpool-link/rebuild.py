"""Rebuild threadpool 1.8.1 and textwrap 0.11.0 with the #115 Rust toolchain."""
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
DISK = HERE.parent/"RE-002-node115-sysinfo-disk-link"
SCRIPT = DISK/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "ce0d877f228ce1b5c246ad50834997dbf369c7a67fa8b5736c2d1783cf8ab539":
    raise ValueError("changed disk proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
pool, system = prior.prior.pool, prior.prior.system
PREFIX = "0ab649f6ff9432dfdf8200b23337eb43a27a435a4ef5634f449efb24e8cf3f6e"
LOCK = "796d0102a99085444c325434584bfe7c67ffacf8761fa7ee42912daf66ae324a"
FIRST, STOP = prior.STOP, 0x5cda380
T = "textwrap-2"
A, B, C, D, E, F, G = U = [f"threadpool-{n}" for n in range(7)]
GROUPS = ((T, (3, 5, 7)), (A, (3, 6, 9, 12, 15, 18, 20, 22)), (B, (3, 6, 11, 14, 17, 20, 23, 25, 28)),
          (C, (13, 16, 19, 25, 28, 34, 37, 39, 41, 44, 46, 48, 50, 53, 55, 66, 71, 69, 73)),
          (D, (3, 6, 9, 12, 17, 20, 23, 25, 27)), (E, (3, 5, 14, 17, 24, 28, 33, 31, 26, 36, 38, 40, 44, 46)),
          (F, (5, 21, 16, 29, 26, 38, 40, 43, 46, 49, 53)), (G, (3, 6, 9, 12, 15, 18, 21, 24, 27, 30, 33)))
SECTIONS = [(u, i) for u, sections in GROUPS for i in sections]
CONTEXT, DUMMY = ("words-std", 1163), ("words-std", 1164)


def load(args):
    e = prior.load(args)
    prior.data(e)
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=e.bridge["registry_sha256"],
                    earlier_registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=LOCK, archives=[], alternatives=[], switches=[],
                    locations=[], tables=[], literals=[], placements=[], aliases=[])
    e.helpers, e.alts = {}, {}
    packages = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())["package"]
    for crate, version, licenses in (("threadpool", "1.8.1", ("LICENSE-MIT", "LICENSE-APACHE")),
                                     ("textwrap", "0.11.0", ("LICENSE",)),
                                     ("num_cpus", "1.17.0", ("LICENSE-MIT", "LICENSE-APACHE"))):
        source, = [p for p in packages if p["name"] == crate and p["version"] == version]
        name = crate+"-"+version
        archive = db.checked(args.crate.parent/(name+".crate"), source["checksum"])
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            for item in licenses:
                content = tar.extractfile(name+"/"+item).read()
                require((HERE/(crate+"-"+item)).read_bytes() == content, "upstream license")
            for entry in tar:
                if entry.name.startswith(name+"/src/") and entry.name.endswith(".rs"):
                    e.paths[entry.name] = tar.extractfile(entry).read().decode().splitlines()
        e.report["archives"].append([name, digest(archive), licenses])
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    for unit in [T]+U+["num_cpus-0", "words-std", "words-core", "words-alloc"]:
        a, b = unit.split("-")
        pattern = b+"-*" if a == "words" else a+"-*-cgu."+b
        file, = sorted(d.glob("poolwords-*."+pattern+".rcgu.o.rcgu.o"))
        obj = e.objects[unit] = db.Object(file.read_bytes())
        for s, _, i, v in obj.syms:
            if s and i:
                e.definitions.setdefault(s, (unit, i, v))
    cursor = FIRST
    for u, i in SECTIONS:
        opts = pool.fixed(e, u, i, FIRST, STOP)
        require(cursor in opts and e.placed.setdefault((u, i), cursor) == cursor, "section "+hex(cursor))
        e.alts[cursor] = [x for x in opts if x != cursor]
        cursor = (e.frames[cursor]["end"]+15)&-16
    require(cursor == STOP and sorted(x for x in e.frames if FIRST <= x < STOP) ==
            [e.placed[key] for key in SECTIONS], "all textwrap and threadpool FDEs")
    return e


def helpers(e):
    u, i = "words-std", 377
    va, = pool.fixed(e, u, i, 0, 1 << 64)
    require("Context3new" in e.objects[u].names[i] and va in e.slots, "unique context helper")
    e.placed[u, i] = va
    e.helpers["context_new"] = [u, i, va, e.slots[va]]
    u, i = "words-alloc", 23
    obj = e.objects[u]
    require("remove13assert_failed" in obj.names[i], "Vec::remove assertion")
    fields = [[p, k, base.url.symbol(s), base.address(e, u, s, j, v, k), add]
              for p, k, (s, _, j, v), add in obj.relocations(i)]
    trials = []
    for va in base.options(e, u, i, True):
        body = ray.apply(e, obj.data(i), va, fields)
        trials.append([va, e.slots[va], digest(body), body == base.expected(e, va)])
    chosen, = [x for x, _, _, ok in trials if ok]
    e.placed[u, i] = chosen
    slot, = e.slots[chosen]
    e.alts[slot] = [s for _, slots, _, ok in trials if not ok for s in slots]
    e.helpers["remove"] = dict(unit=u, section=i, fields=fields, trials=trials)
    u, i = "std-0", 727
    obj = e.objects[u]
    (p, k, (s, _, j, v), add), = obj.relocations(i)
    field = [p, k, s, base.address(e, u, s, j, v, k), add]
    candidates = base.options(e, u, i)
    attempts = []
    for x in candidates:
        body = ray.apply(e, obj.data(i), x, [field])
        attempts.append([x, digest(body), body == base.expected(e, x)])
    va, = [x for x, _, ok in attempts if ok]
    e.placed[u, i] = va
    e.helpers["error_debug"] = [u, i, field, va, attempts]


def data(e):
    helpers(e)
    pos = e.data[prior.B, 54]+len(e.objects[prior.B].data(54))
    for u, indices in ((A, (34, 43)), (B, (43, 52)), (C, (86, 89, 92, 97, 108, 111)), (D, (14, 42, 59)),
                       (E, (54,)), (F, (56,)), (G, (39,))):
        for i in indices:
            word = e.objects[u].data(i)
            if (u, i) == (D, 14):
                pad = (-pos)%4
                require(e.ro[pos-e.rb:pos-e.rb+pad] == bytes(pad), "switch alignment")
                pos += pad
                switch = system.jump(e, D, 14, 12, pos)
            else:
                require(e.ro[pos-e.rb:pos-e.rb+len(word)] == word, "adjacent literal "+str((u, i)))
                e.data[u, i] = pos
                e.report["literals"].append([u, i, pos, word.decode()])
                e.alts[pos] = [e.rb+h.start() for h in re.finditer(re.escape(word), e.ro) if e.rb+h.start() != pos]
            pos += len(word)
    pos = e.data[prior.B, 61]+24
    for u, indices in ((T, (11, 13)), (A, (26, 28, 30, 32, 35, 37, 39, 41)),
                       (B, (31, 33, 35, 37, 39, 41, 44, 46, 48, 50)),
                       (C, (84, 87, 90, 93, 95, 98, 102, 104, 106)),
                       (D, (30, 32, 34, 36, 38, 40, 43, 45, 47, 49, 51, 53, 55, 57)),
                       (E, (56,)), (F, (57, 60)), (G, (36,))):
        obj = e.objects[u]
        for i in indices:
            raw = obj.data(i)
            if len(raw) == 24 and (u, i) != (F, 57):
                ray.location(e, u, i, pos)
                e.alts[pos] = [x for x in e.report["locations"][-1][-1] if x != pos]
            else:
                require(e.tables[pos-e.tb:pos-e.tb+len(raw)] == raw, "raw descriptor")
                fields = []
                for p, k, (s, _, j, v), add in obj.relocations(i):
                    name, n, value = (u, j, v) if j else e.definitions[s]
                    va = e.data[name, n] if (u, i) == (F, 57) else e.placed[name, n]
                    require((k, add, value) == (1, 0, 0) and e.relative[pos+p] == va,
                            "table target "+str((u, i, p)))
                    fields.append([p, name, n, va, e.alts.get(va, [])])
                e.data[u, i] = pos
                e.report["tables"].append([u, i, pos, raw.hex(), fields])
            pos += len(raw)
    return switch


def fields_for(e, u, i):
    obj = e.objects[u]
    fields = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        key = (u, j, v) if j else e.definitions.get(s)
        if k in (22, 23):
            require(key and key[-1] == 0 and key[:2] in (CONTEXT, DUMMY, ("std-0", 1252)), "pool TLS")
            dest = e.offsets[key[:2]]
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
    return fields


def relax(e, tmp, geometry, offsets, words):
    first, stop, align = geometry
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
        "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    (tmp/"loads").write_bytes(b"".join(words))
    for off in offsets:
        def section(start, end):
            if not start <= off < end:
                return f".zero {end-start}"
            return f".zero {off-start}\n.type state,@tls_object\nstate:\n.zero {end-off}"
        asm = f"""
.section .tdata,"awT",@progbits
.balign {align}
{section(0, first)}
.section .tbss,"awT",@nobits
{section(first, stop)}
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
        require([seg[k] for k in ("p_filesz", "p_memsz", "p_align")] == geometry, "TLS segment")
        text = out.get_section_by_name(".text").data()
        for n, before in enumerate(words):
            after = text[7*n:7*n+7]
            require(e.relax.setdefault(before, after[:3]) == after[:3] and
                    after[3:] == struct.pack("<i", off-stop), "TLS relaxation")
            e.report["tls"]["loads"].append([off, before.hex(), after.hex()])


def tls(e, tmp):
    ray.tls(e, tmp)
    info = e.report["tls"]
    require(info == e.rayon["tls"], "panic proof")
    segment, = [s for s in e.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    first, stop, align = geometry = [segment[k] for k in ("p_filesz", "p_memsz", "p_align")]
    o = e.objects["words-std"]
    require(o.names[1164].startswith(".tdata.") and "5DUMMY" in o.names[1164] and o.data(1164) == b"\0" and
            o.names[1163].startswith(".tbss.") and "7CONTEXT" in o.names[1163] and
            o.sec[1163][5] == 16 and o.sec[1163][8] == 8, "std mpmc slots")
    contexts = list(range(first, stop-16+1, 8))
    dummies = [n for n, b in enumerate(segment.data()) if b == 0]
    words = sorted({e.objects[u].data(i)[p-3:p+4] for u, i in SECTIONS
                    for p, k, _, add in e.objects[u].relocations(i) if k == 22 and add == -4})
    info.update(loads=[], contexts=contexts, dummies=dummies, outcomes=[])
    relax(e, tmp, geometry, [first+8, first-8], words)
    outcomes = []
    e.trials = bytearray()
    e.offsets.update({CONTEXT: -stop, DUMMY: -stop})
    # For a joint trial on array, compare each complete method at every possible
    # pair. The disjoint list method needs only CONTEXT, so it can also fix the
    # context for an independent DUMMY search on the zero-capacity method.
    for (u, i), context_options, dummy_options in (
            ((B, 14), contexts, dummies), ((A, 9), contexts, [None]), ((D, 9), [], dummies)):
        if not context_options:
            context_options = [outcomes[1][0]]
        va = e.placed[u, i]
        fields = fields_for(e, u, i)
        raw = e.objects[u].data(i)
        trial = bytearray(ray.apply(e, raw, va, fields))
        target = base.expected(e, va)
        c = [p for p, k, s, _, _ in fields if k == 22 and "7CONTEXT" in s]
        d = [p for p, k, s, _, _ in fields if k == 22 and "5DUMMY" in s]
        require(c and len(d) == (u != A) and len(c)+len(d) == sum(f[1] == 22 for f in fields), "slot references")
        rows, ok, examples = [], [], []
        offset = len(e.trials)
        for x in context_options:
            for p in c:
                struct.pack_into("<i", trial, p, x-stop)
            hashes = bytearray()
            for y in dummy_options:
                if d:
                    struct.pack_into("<i", trial, d[0], y-stop)
                hashes.extend(sha256(trial).digest())
                if trial == target or (x == context_options[0] and y in (dummy_options[0], dummy_options[-1])):
                    examples.append([x, y, hashes[-32:].hex(), trial == target])
                if trial == target:
                    ok.append([x, y])
            e.trials.extend(hashes)
            rows.append([x, digest(hashes) if len(hashes) > 32 else hashes.hex()])
        winner, = ok
        outcomes.append(winner)
        info["outcomes"].append(dict(va=va, context_sites=c, dummy_sites=d, hashes=rows, match=winner,
                                      selection="whole FDE trial equality", samples=examples, offset=offset,
                                      trials=len(context_options)*len(dummy_options)))
    require(outcomes[0] == outcomes[2] and outcomes[0][0] == outcomes[1][0], "separate TLS witnesses")
    info["trial_sha256"] = digest(e.trials)
    info["trial_bytes"] = len(e.trials)
    context, dummy = outcomes[0]
    info["context"], info["dummy"] = context, dummy
    e.donors = {}
    # Array receives both placements from list and zero. Neither donor uses
    # the array method. List and zero each receive only the joint array pair.
    for key, witnesses in [((A, 9), (0,)), ((B, 14), (1, 2)), ((D, 9), (0,))]:
        sites = [info["outcomes"][n]["va"] for n in witnesses]
        require(e.placed[key] not in sites, "disjoint TLS donors")
        chosen = outcomes[witnesses[-1]]
        e.donors[key] = {CONTEXT: chosen[0]-stop, DUMMY: chosen[1]-stop}
        info.setdefault("held_out", []).append([e.placed[key], sites, chosen])
    relax(e, tmp, geometry, [context, context+8, dummy, dummy+1], words)
    for off, delta in [(context, 8), (dummy, 1), (info["panic"], 8)]:
        e.alts[off-stop] = [off-stop+delta, off-stop-delta]


def link(e, u, i):
    va = e.placed[u, i]
    obj = e.objects[u]
    raw = obj.data(i)
    if (u, i) in e.donors:
        e.offsets.update(e.donors[u, i])
    fields = fields_for(e, u, i)
    linked = ray.apply(e, raw, va, fields)
    require(linked == base.expected(e, va), "complete FDE "+hex(va))
    controls = []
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
    dep = "vendored-crates"
    stem = build["symbol"].removeprefix("unlikely.")
    if "5alloc" in stem[:12]:
        dep = "rust-alloc"
    if "4core" in stem[:12]:
        dep = "rust-core"
    if "3std" in stem[:12] or "$LT$std.." in stem[:20]:
        dep = "rust-std"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def aliases(e, all_rows):
    by_va = {row["start"]: row for row in all_rows}
    for u, i in SECTIONS:
        va = e.placed[u, i]
        opts = e.alts.get(va, [])
        if not opts:
            continue
        raw = e.objects[u].data(i)
        row = by_va[va]
        fields = row["builds"][0]["fields"]
        routes = []
        for x in sorted([va]+opts):
            trial = [[p, k, name, x if d == va else d, delta] for p, k, name, d, delta in fields]
            result = ray.apply(e, raw, x, trial)
            dest = by_va[x]
            routes.append([dest["id"], x, dest["offset"], len(result), dest["status"],
                           digest(result), result == base.expected(e, x)])
        addresses = [f[3] for f in fields]
        tables = [[a, j, pos, p] for a, j, pos, _, entries in e.report["tables"]
                  for p, name, n, value, _ in entries if (name, n) == (u, i)]
        e.report["aliases"].append(dict(unit=u, section=i, chosen=va, tables=tables,
                                        destinations=addresses, placements=routes))


def rebuild(args, tmp):
    e = load(args)
    tables = data(e)
    tls(e, tmp)
    if args.trial_output:
        args.trial_output.write_bytes(e.trials)
    proof = json.loads(db.checked(DISK/"linked-comparison.json", PREFIX))
    prefix, = proof["runs"]
    previous = db.checked(DISK/"linked-text.bin", proof["text_sha256"])
    start = prefix["first"]
    require(start == 0x5caca20 and prefix["stop"] == FIRST and len(previous) == FIRST-start,
            "adjacent disk image")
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
                row.update(status="previously_covered", offset=va-start)
                covered.append(row)
                continue
            require(before == row["unlinked_sha256"], "unlinked source section")
            row.update(status="upgrade")
        else:
            row.update(id=f"node115-threadpool-{va:x}", end=end, status="new")
        row["offset"] = len(code)
        code.extend(body)
        rows.append(row)
    require(len(rows) == 73 and len(covered) == 11, "threadpool cohort")
    aliases(e, rows+covered)
    local = base.codec.uw.z.align_text(tmp, layout, joined, FIRST)
    require(len(local) == STOP-FIRST and local == e.text[FIRST-e.base:STOP-e.base], "aligned threadpool image")
    text = previous+local
    methods = [v for v in e.frames if start <= v < STOP]
    require(len(methods) == prefix["methods"]+len(SECTIONS) and text == e.text[start-e.base:STOP-e.base],
            "unmasked contiguous image")
    padding = len(text)-sum(e.frames[v]["end"]-v for v in methods)
    runs = [dict(first=start, stop=STOP, methods=len(methods), offset=0, bytes=len(text),
                 padding=padding, sha256=digest(text))]
    e.report.update(helpers=e.helpers, records=rows, previously_covered=covered, runs=runs,
                    prefix_sha256=PREFIX, code_bytes=len(code), code_sha256=digest(code),
                    switch_sha256=digest(tables), text_sha256=digest(text))
    return {"linked-code.bin": code, "linked-text.bin": text, "switches.bin": tables,
            "linked-comparison.json": (json.dumps(e.report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry", "latest", "target-dir", "crate", "snapshot"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--trial-output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, content in outputs.items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(content)
        else:
            require((HERE/name).read_bytes() == content, "changed "+name)
        print(digest(content), name)
