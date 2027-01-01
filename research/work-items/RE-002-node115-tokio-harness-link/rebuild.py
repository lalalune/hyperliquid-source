"""Rebuild the Tokio task harness and vtable for Linux node 115."""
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
THREAD = HERE.parent/"RE-002-node115-sysinfo-threadpool-link"
SCRIPT = THREAD/"rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "9b98b7895f2bc810e49d6859d8591433f32b47b5de56aeb7c10067c110c6c5d3":
    raise ValueError("changed threadpool proof")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
ray, base, db, digest, require = prior.ray, prior.base, prior.db, prior.digest, prior.require
PREFIX = "96b5b4327e139ed98b04a87e39aec0006f42dcd10fc2c53b582023876db294af"
KECCAK = "ba3e162d3bfbae8d70f879803ddb35a60eba7702a3b41636ebd806488303a1b4"
IMAGE = "c54470630c6570212addd0df51dcf64d04d4dfa5c17900499c2c7bdb799966b5"
WORKER = "8ddda01c8648860b5a2828b642e6072eb2a37ca1aaa91b7e4460519976f42341"
LOCK = "35229544fd8812441cbabce7a9ed34966ee53bbcbcd729e681f9b5208738ccc3"
A, B, C, D = "tokio-00", "tokio-02", "tokio-07", "tokio-12"
MODELS = (20, 23, 28, 31)
FIRST, STOP = 0x5cdb040, 0x5cdbf20
BLOCKS = ((FIRST, STOP, A, (3, 6, 9, 12, 17, *MODELS)),
          (0x5ce0ce0, 0x5ce0da0, D, (22,)), (0x5ce0e50, 0x5ce0ec0, D, (25,)),
          (0x5ce1320, 0x5ce1530, D, (37, 46, 48, 50, 52, 58, 61, 63)),
          (0x5ce8580, 0x5ce8620, C, (45,)), (0x5ce90f0, 0x5ce9190, C, (68,)),
          (0x5cf58d0, 0x5cf5ae0, B, (19, 22, 24, 27)))
SECTIONS = [(u, i) for _, _, u, indices in BLOCKS for i in indices]


def load(args):
    e = prior.load(args)
    e.report = dict(target_sha256=db.prior.TARGET, registry_sha256=e.bridge["registry_sha256"],
                    earlier_registry_sha256=ray.LEDGER, base_registry_sha256=base.REGISTRY,
                    lock_sha256=LOCK, runtime_lock=base.LOCK, worker_report_sha256=WORKER,
                    alternatives=[], switches=[], tls_controls=[], models=[], locations=[], literals=[],
                    tables=[], placements=[])
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    tokio, = [p for p in lock["package"] if p["name"] == "tokio"]
    require(tokio["version"] == "1.53.1" and digest(args.crate.read_bytes()) == tokio["checksum"], "Tokio archive")
    e.report["tokio_archive"] = tokio
    e.helpers, e.alts = {}, {}
    d = args.target_dir/"x86_64-unknown-linux-gnu/release/deps"
    path, = d.glob("taskguard.tokio-*-cgu.00.rcgu.o.rcgu.o")
    e.executable = e.objects[A]
    obj = e.objects[A] = db.Object(path.read_bytes())
    for i in (*BLOCKS[0][-1], 25):
        require(obj.names[i] == e.executable.names[i], "source identities")
    for start, stop, u, indices in BLOCKS:
        cursor = start
        for i in indices:
            o = e.objects[u]
            require(o.sec[i][8] == 16 and e.frames[cursor]["end"] == cursor+len(o.data(i)), "size "+hex(cursor))
            if u == A and i in MODELS:
                require(o.sec[i][5] != e.executable.sec[i][5], "different TLS models")
            else:
                opts = prior.pool.fixed(e, u, i, FIRST, base.STOP)
                require(cursor in opts, "section "+hex(cursor))
                e.alts[cursor] = [x for x in opts if x != cursor]
            e.placed[u, i] = cursor
            cursor = (e.frames[cursor]["end"]+15)&-16
        require(cursor == stop and sorted(x for x in e.frames if start <= x < stop) ==
                [e.placed[u, i] for i in indices], "contiguous task FDEs")
    return e


def anchors(e):
    packet = json.loads(db.checked(HERE.parent/"RE-002-node115-tokio-worker-link/linked-comparison.json", WORKER))
    require(e.worker == packet, "worker report")
    # Independent Builder::drop witness. Re-link every three-slot assignment.
    row = packet["finite"][0]
    obj = e.objects[row["unit"]]
    i, va = row["section_index"], row["va"]
    require(not row["credit"] and va not in [e.placed[key] for key in SECTIONS] and
            digest(obj.data(i)) == row["unlinked_sha256"], "disjoint builder")
    addresses = e.slots[e.placed[C, 45]]
    require(row["candidates"] == [addresses]*3, "Arc slots")
    trials = []
    for choice, sha, result in row["trials"]:
        fields = []
        for p, k, (s, _, j, v), add in obj.relocations(i):
            if s in row["symbols"]:
                n = row["symbols"].index(s)
                require(e.definitions[s] == (C, 45, 0) and k == 9 and p in row["positions"][n], "Arc alias")
                addr = choice[n]
            else:
                addr = base.address(e, row["unit"], s, j, v, k)
            fields.append([p, k, s, addr, add])
        linked = ray.apply(e, obj.data(i), va, fields)
        require(digest(linked) == sha and result == (linked == base.expected(e, va)), "Builder assignment")
        trials.append([choice, sha, result])
    chosen, = [c for c, _, ok in trials if ok]
    require(len({tuple(c) for c, _, _ in trials}) == len(addresses)**3 == 27, "Builder trial scope")
    for s, dest in zip(row["symbols"], chosen):
        require(packet["aliases"][s] == [va, dest], "Builder witness")
        e.special[s] = dest
        e.alts[dest] = [x for x in addresses if x != dest]
    e.report["builder"] = row
    # Complete RawWaker table and GOT slot.
    proof = packet["waker"]
    pos = proof["pos"]
    obj = e.objects["tokio-15"]
    require(e.slots[pos] == [proof["slot"]] and
            e.tables[pos-e.tb:pos-e.tb+32] == obj.data(90), "worker GOT")
    for p, k, (_, _, j, v), add in obj.relocations(90):
        method, = [r for r in packet["records"] if r["start"] == proof["methods"][p//8]]
        require((k, v, add) == (1, 0, 0) and method["sha256"] == digest(base.expected(e, method["start"])) and
                method["unlinked_sha256"] == digest(obj.data(j)) and e.relative[pos+p] == method["start"],
                "RawWaker route")
    e.report["waker"] = proof
    e.data["tokio-15", 90] = proof["slot"]
    for i in (70, 73):
        va, = prior.pool.fixed(e, B, i, FIRST, base.STOP)
        e.placed[B, i] = va
        e.report["placements"].append([B, i, va, digest(e.objects[B].data(i)), e.old[va]["id"]])


def data(e):
    anchors(e)
    obj = e.objects[B]
    raw = obj.data(130)
    refs = []
    for p, k, (s, _, j, v), add in obj.relocations(130):
        n, i, value = e.definitions[s]
        require((p, k, n, value, add) == (8*len(refs), 1, D, 0, 0), "task pointer")
        refs.append([p, i, e.placed[D, i]])
    pos, = [p for p, x in e.relative.items() if x == refs[0][2] and
            all(e.relative.get(p+a) == d for a, _, d in refs)]
    require(len(raw) == 80 and len(refs) == 7 and e.tables[pos-e.tb:pos-e.tb+80] == raw, "task vtable")
    e.report["tables"].append([B, 130, pos, raw.hex(), refs])
    obj = e.objects[A]
    anchor = base.literal(e, obj.data(44))
    for i in (44, 41, 34):
        word = obj.data(i)
        if i != 44:
            anchor -= len(word)
        opts = [e.rb+h.start() for h in re.finditer(re.escape(word), e.ro)]
        require(anchor in opts, "consecutive harness literals")
        e.report["literals"].append([A, i, anchor, word.decode(), opts])
        e.data[A, i] = anchor
        e.alts[anchor] = [x for x in opts if x != anchor]
    obj = e.objects["tokio-14"]
    addr = base.literal(e, obj.data(127))-len(obj.data(124))
    require(obj.data(124) == e.objects[A].data(41) and e.alts[e.data[A, 41]] == [addr], "second assertion")
    e.data["tokio-14", 124] = addr
    e.alts[addr] = [e.data[A, 41]]
    table = prior.system.jump(e, A, 25, 23, anchor-32)
    require(len(table) == 32, "poll switch")
    return table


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
        raw, original = obj.data(i), e.executable.data(i)
        rows = []
        ops = obj.relocations(i)
        for n, (p, k, (s, _, j, v), add) in enumerate(ops):
            if k == 20:
                q, kind, (sym, _, _, _), delta = ops[n+1]
                require((q-p, kind, sym, delta) == (5, 4, "__tls_get_addr", -4), "TLS pair")
            if k in (20, 21):
                require(e.definitions[s] == ("std-0", 1252, 0), "panic TLS symbol")
                name = "panic"
            elif s == "__tls_get_addr":
                require(k == 4 and n and ops[n-1][1] == 20, "TLS call")
                name = s
            else:
                continue
            kind = {20:"TLSLD", 21:"DTPOFF32", 4:"PLT32"}[k]
            rels.append(f".reloc _start+{len(content)+p},R_X86_64_{kind},{name}{add:+d}")
            rows.append([p, k, name, add])
        require([k for _, k, _, _ in rows] in ([20, 4, 21, 21], [20, 4, 21, 21]*3), "TLS operations")
        spans.append((i, len(content), len(raw)))
        content.extend(raw)
        e.tls_fields[i] = rows
        e.relaxed[i] = {}
        require(len(original) != len(raw), "executable size control")
        e.report["models"].append(dict(section=i, bytes=len(raw), source_sha256=digest(raw),
                                       earlier_bytes=len(original), earlier_sha256=digest(original), fields=rows,
                                       earlier_matches=False))
    linker = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()) / \
        "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    (tmp/"input").write_bytes(content)
    for delta in (0, 8):
        p = info["panic"]+delta
        asm = f"""
.section .tdata,"awT",@progbits
.balign {align}
.zero {start}
.section .tbss,"awT",@nobits
.zero {p-start}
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
            ranges = [(q-3, q+9) if k == 20 else (q, q+4)
                      for q, k, _, _ in e.tls_fields[i] if k != 4]
            require(all(x == y or any(l <= n < r for l, r in ranges)
                        for n, (x, y) in enumerate(zip(src, linked))), "changes confined to TLS")
            for q, k, name, add in e.tls_fields[i]:
                if k == 21:
                    require(struct.unpack_from("<i", linked, q)[0] == p-stop+add, "DTPOFF32")
            e.relaxed[i][delta] = linked


def link(e, u, i):
    va = e.placed[u, i]
    if u != A or i not in MODELS:
        return prior.prior.bridge.link(e, u, i)
    obj = e.objects[u]
    raw = obj.data(i)
    template = e.relaxed[i][0]
    fields = []
    for p, k, (s, _, j, v), add in obj.relocations(i):
        if k in (20, 21) or s == "__tls_get_addr":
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
    wrong = ray.apply(e, e.relaxed[i][8], va, fields)
    require(wrong != linked, "shifted TLS destination")
    e.report["tls_controls"].append([va, 8, digest(wrong)])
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
    build["relaxed_sha256"] = digest(template)
    build["tls_fields"] = e.tls_fields[i]
    dep = "vendored-crates"
    return dict(start=va, fde=e.frames[va]["fde"], component="foundation", dependency=dep, builds=[build],
                unlinked_sha256=digest(raw), sha256=digest(linked),
                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, linked))), linked


def aliases(e, rows):
    seen = {row["start"]: row for row in rows}
    routes = []
    for u, i in SECTIONS:
        va = e.placed[u, i]
        if not e.alts.get(va):
            continue
        row = seen[va]
        fields = row["builds"][0]["fields"]
        options = []
        for x in sorted([va]+e.alts[va]):
            require(x in seen, "complete alias group")
            other = seen[x]
            body = ray.apply(e, e.objects[u].data(i), x, fields)
            options.append([other["id"], x, other["offset"], len(body), digest(body), body == base.expected(e, x)])
        routes.append([u, i, va, options])
    # The same 21-byte deallocator occurs as a RawVec drop alias in unit 02.
    va = e.placed[B, 22]
    obj = e.objects[B]
    require(obj.data(22) == obj.data(98) and obj.relocations(22) == obj.relocations(98), "same allocator")
    e.placed[B, 98] = va
    duplicate, _ = link(e, B, 98)
    require(duplicate["sha256"] == seen[va]["sha256"], "allocator alias")
    e.report["equivalent_deallocator"] = dict(id=seen[va]["id"], build=duplicate["builds"][0],
                                             offset=seen[va]["offset"], length=21, sha256=duplicate["sha256"])
    e.report["aliases"] = routes


def rebuild(args, tmp):
    e = load(args)
    switch = data(e)
    tls(e, tmp)
    rows, code = [], bytearray()
    bodies = {}
    for u, i in SECTIONS:
        row, body = link(e, u, i)
        va = row["start"]
        end = e.frames[va]["end"]
        old = [r for r in e.old.values() if r["start"] < end and r["end"] > va]
        if old:
            r, = old
            before = r["source"]["body_sha256"]
            require((r["start"], r["end"], r["target_body_sha256"]) == (va, end, row["sha256"]) and
                    before == row["unlinked_sha256"] and before != row["sha256"], "upgrade "+hex(va))
            row.update(id=r["id"], length=len(body), component=r["component"], dependency=r["dependency"],
                       prior_sha256=before, status="upgrade")
        else:
            row.update(id=f"node115-tokio-harness-{va:x}", end=end, status="new")
        row["offset"] = len(code)
        code.extend(body)
        bodies[va] = body
        rows.append(row)
    require(len(rows) == 25 and sum(r["status"] == "upgrade" for r in rows) == 9, "scope")
    aliases(e, rows)
    proof = json.loads(db.checked(THREAD/"linked-comparison.json", PREFIX))
    previous, = proof["runs"]
    start = previous["first"]
    text = bytearray(db.checked(THREAD/"linked-text.bin", proof["text_sha256"]))
    require(start == 0x5caca20 and previous["stop"] == prior.STOP and len(text) == prior.STOP-start,
            "threadpool prefix")
    path = HERE.parent/"RE-002-node115-p256-keccak-sha2-link"
    evidence = json.loads(db.checked(path/"linked-comparison.json", KECCAK))
    image = db.checked(path/"linked-code.bin", IMAGE)
    kept = []
    for item in evidence["records"]:
        va = item["start"]
        if not prior.STOP <= va < FIRST:
            continue
        size = item["end"]-va
        body = image[item["offset"]:item["offset"]+size]
        require(e.frames[va]["end"] == item["end"] and digest(body) == item["sha256"] and
                body == base.expected(e, va) and e.old[va]["id"] == item["id"] and
                e.old[va]["source"]["body_sha256"] == digest(body), "tiny-keccak")
        kept.append([item["id"], va, size, item["offset"], digest(body)])
        bodies[va] = body
    require(len(kept) == 3, "keccak count")
    runs = []
    for left, right, _, _ in BLOCKS:
        anchor = prior.STOP if left == FIRST else left
        layout, raw = [], bytearray()
        for va in sorted(v for v in e.frames if anchor <= v < right):
            layout.append(dict(start=va, end=e.frames[va]["end"], offset=len(raw)))
            raw.extend(bodies[va])
        local = base.codec.uw.z.align_text(tmp, layout, raw, anchor)
        require(local == e.text[anchor-e.base:right-e.base], "aligned range "+hex(anchor))
        pos = 0 if left == FIRST else len(text)
        text.extend(local)
        a = start if left == FIRST else left
        methods = [x for x in e.frames if a <= x < right]
        require(text[pos:] == e.text[a-e.base:right-e.base], "contiguous image")
        runs.append(dict(first=a, stop=right, offset=pos, methods=len(methods), bytes=right-a,
                         padding=right-a-sum(e.frames[x]["end"]-x for x in methods), sha256=digest(text[pos:])))
    e.report.update(helpers=e.helpers, records=rows, prior_keccak=kept, runs=runs,
                    prefix_sha256=PREFIX, keccak_sha256=KECCAK, code_bytes=len(code), code_sha256=digest(code),
                    switch_sha256=digest(switch), text_sha256=digest(text))
    return {"linked-code.bin": code, "linked-text.bin": text, "switches.bin": switch,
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
