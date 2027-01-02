"""Rebuild node #115 clap _version with independent ThreadId TLS evidence."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import tempfile
import subprocess
import struct


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-002-node115-clap-alloc-roles-link"
L = runpy.run_path(str(SOURCE / "rebuild.py"))
TARGET, RANGE, digest, require, symbol, relocations, apply = [L[k] for k in
    ("TARGET", "RANGE", "digest", "require", "symbol", "relocations", "apply")]


USAGE = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-usage-link/rebuild.py"))
build, unique, adjacent, PREFIX = [USAGE[k] for k in ("build", "unique", "adjacent", "PREFIX")]


ENTRY = 0x1639750


def geometry(image):
    require(image[:6] == b"\x7fELF\x02\x01", "ELF64 LE")
    start = struct.unpack_from("<Q", image, 32)[0]
    stride, count = struct.unpack_from("<HH", image, 54)
    entries = [struct.unpack_from("<IIQQQQQQ", image, start+i*stride) for i in range(count)]
    (filesz, memsz, align), = [item[5:] for item in entries if item[0] == 7]
    require(filesz < memsz and not memsz % align, "aligned PT_TLS")
    return filesz, memsz, align


def relax(before, kind, add, displacement):
    require(kind == 22 and add == -4 and len(before) == 7 and before[:2] == b"\x48\x8b" and
            before[2] in (0x0d, 0x15) and before[3:] == bytes(4), "GOTTPOFF form")
    return b"\x48\xc7"+bytes([0xc0 | (before[2] >> 3)])+struct.pack("<i", displacement)


def link(v, raw, fields, slots):
    code = bytearray(raw)
    for (p, k, a, name), q in zip(fields, slots, strict=True):
        if k == 22:
            code[p-3:p+4] = relax(raw[p-3:p+4], k, a, q)
        else:
            require(k in (2, 4, 9) and raw[p:p+4] == bytes(4), "compiler relocation")
            struct.pack_into("<i", code, p, q+a-v-p)
    return bytes(code)


def verify_tls(image, prior, displacement, caller_load, witness_load):
    start, stop, align = geometry(image)
    require(start <= stop+displacement <= stop-16 and displacement % 8 == 0, "TLS object offset")
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    linker = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    outputs = []
    words = caller_load+witness_load
    with tempfile.TemporaryDirectory() as temp:
        tmp = Path(temp)
        (tmp / "words").write_bytes(words)
        for rel in (displacement, displacement+8):
            # Both instructions and both relocations come from compiler
            # objects. Recreate only the segment geometry for this check.
            asm = f"""
.section .tdata,"awT",@progbits
.balign {align}
.zero {start}
.section .tbss,"awT",@nobits
.zero {stop+rel-start}
.type current_id,@tls_object
current_id:
.zero {-rel}
.text
.globl _start
_start:
.incbin "words"
.reloc _start+3,R_X86_64_GOTTPOFF,current_id-4
.reloc _start+10,R_X86_64_GOTTPOFF,current_id-4
"""
            subprocess.run(["as", "--64", "-o", "trial.o"], cwd=tmp, input=asm, text=True, check=True)
            subprocess.run([linker, "-flavor", "gnu", "-pie", "trial.o", "-o", "linked"], cwd=tmp, check=True)
            result = (tmp / "linked").read_bytes()
            require(geometry(result) == (start, stop, align), "test linkage geometry")
            section, = [s for s in prior["PREV"]["sections"](result) if s["name"] == ".text"]
            code = result[section["offset"]:section["offset"]+section["size"]]
            require(code == relax(caller_load, 22, -4, rel)+relax(witness_load, 22, -4, rel),
                    "independent rust-lld relaxation")
            outputs.append(dict(displacement=rel, offset=stop+rel, instructions=code.hex()))
    failures = []
    for before, k, a in ((caller_load, 2, -4), (caller_load, 9, -4), (caller_load, 23, -4),
                         (caller_load, 22, 0), (b"\x48\x8d"+caller_load[2:], 22, -4),
                         (caller_load[:-1]+b"\x01", 22, -4)):
        try:
            relax(before, k, a, displacement)
        except ValueError:
            failures.append(dict(source=before.hex(), kind=k, addend=a))
        else:
            raise ValueError("malformed TLS accepted")
    return dict(filesz=start, memsz=stop, align=align, source=words.hex(), rejected=failures,
                linked=outputs, displacement=displacement)


def counter(read, frames, std, exhausted, original, displacement, wanted):
    # Verify the compiler ThreadId path has two references to COUNTER,
    # one use of the TLS id, and the exhausted branch.
    refs = {p: symbol(std, f) for p, k, a, f in std.rels(465)}
    require(refs[52] == refs[79] == wanted[109] and refs[13] == wanted[38] and
            refs[130] == wanted[1989], "ThreadId source")
    cs = L["cs"]
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    rows = []
    for v, fr in frames.items():
        if fr["end"]-v != 442:
            continue
        b = read(v, 442)
        if relax(original, 22, -4, displacement) not in b:
            continue
        ins = list(md.disasm(b, v))
        calls = {t.address for t in ins if t.mnemonic == "call" and
                 t.operands[0].type == cs.x86.X86_OP_IMM and t.operands[0].imm == exhausted}
        if not calls:
            continue
        for j, op in enumerate(ins):
            if op.mnemonic != "lock cmpxchg" or j < 5:
                continue
            load, nop, cmp_, je, lea, cas, jne, save = ins[j-5:j+3]
            if (load.mnemonic, nop.mnemonic, cmp_.mnemonic, je.mnemonic, lea.mnemonic,
                    jne.mnemonic, save.mnemonic) != ("mov", "nop", "cmp", "je", "lea", "jne", "mov"):
                continue
            if je.operands[0].imm not in calls or jne.operands[0].imm != cmp_.address:
                continue
            rax = cs.x86.X86_REG_RAX
            require(cmp_.operands[0].reg == load.operands[0].reg == lea.operands[1].mem.base == rax and
                    cmp_.operands[1].imm == -1 and lea.operands[1].mem.disp == 1 and
                    lea.operands[0].reg == cas.operands[1].reg == save.operands[1].reg and
                    save.operands[0].mem.segment == cs.x86.X86_REG_FS and
                    save.operands[0].mem.base == cs.x86.X86_REG_RCX, "ThreadId loop")
            require(load.operands[1].mem.base == cas.operands[0].mem.base == cs.x86.X86_REG_RIP,
                    "counter operands")
            address = load.address+load.size+load.operands[1].mem.disp
            require(cas.address+cas.size+cas.operands[0].mem.disp == address, "counter read and update")
            rows.append(dict(start=v, sha256=digest(b), read=load.address-v, update=cas.address-v,
                             address=address, exhausted_call=je.operands[0].imm-v))
    address, = {r["address"] for r in rows}
    require(len(rows) == 2, "two counter witnesses")
    return address, rows


def predict(image, prior, directory, o, s, hits, positions, refs, frames, all_frames, links):
    sections = {x["name"]: x for x in prior["PREV"]["sections"](image)}
    ro, got = sections[".rodata"], sections[".got"]
    data = image[ro["offset"]:ro["offset"]+ro["size"]]
    file, = sorted(directory.glob("w5_cli*.std-*.rcgu.o"))
    std = prior["NAME"]["Object"](file.read_bytes())
    source = o.symbol_bytes(s)
    wanted = {p: symbol(o, f) for p, k, a, f in o.rels(s[2])}
    roles = {}
    proof = dict(sysroot={}, locations=[], vectors={})

    def read(q, size):
        require(q+size <= ENTRY or ENTRY+len(source) <= q, "caller as witness")
        return prior["read_va"](image, q, size)

    def bind(p, q, method, other=()):
        roles[wanted[p]] = q, dict(method=method, alternatives=sorted(set(other)-{q}))

    def locate(b):
        off = -1
        while (off := data.find(b, off+1)) >= 0:
            yield ro["address"]+off

    targets, direct = {}, defaultdict(set)
    for i in (20, 22, 114, 282, 361, 454, 600, 727, 730):
        fn, = [f for f in std.syms if f[2] == i and f[1] == 2]
        b = std.symbol_bytes(fn)
        fs = relocations(std, fn)
        options = []
        for v, fr in all_frames.items():
            if fr["end"]-v != len(b) or v == ENTRY:
                continue
            t = read(v, len(b))
            vals = [struct.unpack_from("<i", t, p)[0]+(0 if k == 22 else v+p-a)
                    for p, k, a, n in fs]
            if link(v, b, fs, vals) == t:
                options.append((v, vals))
        (v, vals), = options
        targets[i] = v
        proof["sysroot"][i] = dict(start=v, symbol=fn[0], source_sha256=digest(b), fields=fs,
                                     bindings=vals, sha256=digest(read(v, len(b))), length=len(b))
        for (p, k, a, n), t in zip(fs, vals):
            direct[k, n].add(t)
    for p, i in ((86, 20), (1061, 454), (1989, 600), (2027, 361)):
        require(wanted[p] == proof["sysroot"][i]["symbol"], "std identity")
        t = targets[i]
        if p == 2027:
            t, = [q for q, dest in links.items() if dest == t and got["address"] <= q < got["address"]+got["size"]]
        bind(p, t, "unique std section")
    for p, k in ((27, 2), (38, 22), (2045, 9)):
        t, = direct[k, wanted[p]]
        bind(p, t, "disjoint sysroot references")
    require(direct[4, wanted[1061]] == {targets[454]}, "flush call and section agree")
    original = source[35:42]
    require(original == source[90:97], "same initial-exec form")
    (site, kind, add, ref), = [x for x in std.rels(282) if x[1] == 22]
    require((add, ref[1], ref[4]) == (-4, 6, 8) and ref[0] == wanted[38] == wanted[93] and
            std.secs[ref[2]]["name"].startswith(".tbss."), "ThreadId TLS definition")
    displacement = roles[wanted[38]][0]
    proof["tls"] = verify_tls(image, prior, displacement, original, std.section(282)[site-3:site+4])
    addr, proof["counter"] = counter(read, all_frames, std, targets[600], original, displacement, wanted)
    bind(109, addr, "paired ThreadId loops", [roles[wanted[27]][0]])

    # Match unique path/line/column records and the adjacent format messages.
    def location(obj, i):
        b = obj.section(i)
        (off, k, a, f), = obj.rels(i)
        size = int.from_bytes(b[8:16], "little")+1
        path = obj.section(f[2])[f[3]+a:f[3]+a+size]
        require((off, k, b[:8], len(b)) == (0, 1, bytes(8), 24) and path.endswith(b"\0"), "Location")
        base = unique(data, path, ro["address"])
        options = sorted(q for q, t in links.items() if t == base and read(q+8, 16) == b[8:])
        line, col = struct.unpack_from("<II", b, 16)
        proof["locations"].append(dict(path=path[:-1].decode(), line=line, column=col, options=options))
        return options

    for p in (1996, 2003, 2039):
        f, = [f for f in std.syms if f[2] and f[0] == wanted[p]]
        if p == 1996:
            bind(p, unique(data, std.section(f[2]), ro["address"]), "unique lock message")
        else:
            q, = location(std, f[2])
            bind(p, q, "unique sysroot Location")
    (obj, flush), = hits[0x166aa00]
    require(flush[2] == 22 and flush[0] == wanted[1017], "stdout unit")
    for p, i in ((472, 98), (522, 95), (529, 96)):
        require(any(f[2] == i and f[0] == wanted[p] for f in obj.syms), "stdout data identity")
    members = {p: symbol(obj, f) for p, k, a, f in obj.rels(98) if k == 1 and a == 0}
    require(sorted(members) == [0, 24, 32, 40], "stdout vtable")
    q, = [q for q, t in links.items() if all(links.get(q+p) in positions[n] for p, n in members.items())]
    require(read(q, 48) == obj.section(98), "table contents")
    proof["table"] = dict(start=q, methods={p: [n, links[q+p]] for p, n in members.items()})
    bind(472, q, "stdout adapter vtable")
    opts = location(obj, 96)
    require(q+48 in opts, "bracketed Location")
    bind(529, q+48, "adjacent Location", opts)
    msg = unique(data, obj.section(95)+obj.section(100), ro["address"])
    bind(522, msg, "adjacent stdout messages", locate(obj.section(95)))

    # Identify the first local Display through the aligned compiler
    # section run ending at the uniquely placed next parser method.
    cursor = 0x162c890
    proof["display"] = []
    for i in (21, 19, 17, 16, 14, 13, 11, 9, 7, 5, 3):
        if i != 21:
            cursor -= (len(o.section(i))+15) & ~15
        require(any(obj == o and f[2] == i for obj, f in hits[cursor]), "local section chain")
        proof["display"].append(dict(section=i, start=cursor, sha256=digest(o.section(i))))
        if i == 9:
            require(cursor in positions[wanted[1817]], "Display identity")
            bind(1817, cursor, "local Display section", positions[wanted[1817]])

    f, = [f for p, k, a, f in o.rels(s[2]) if p == 479]
    b = o.section(f[2])[f[3]:f[3]+f[4]]
    opts = list(locate(b))
    q, = [t for t in opts if data[t-ro["address"]-1] == 0]
    bind(479, q, "whole merged format", opts)
    # Bound the vector pool between a merged string and an independently
    # referenced nonmergeable four-byte compiler constant.
    (other, _), = hits[0x1641570]
    lo = unique(data, other.section(98)[320:328], ro["address"])+8
    upper, = [f[0] for f in o.syms if f[2] == 246 and f[4] == 4]
    hi, = refs[2, upper]
    require(o.section(246) == read(hi, 4) == b"help", "pool limit")
    proof["pool"] = dict(lo=lo, hi=hi, symbol=upper, sites=refs[2, upper][hi])
    for p, k, a, f in o.rels(s[2]):
        if f[2] != 102:
            continue
        b = o.section(102)[f[3]:f[3]+16]
        opts = [q for q in locate(b) if q % 16 == 0]
        q, = [q for q in opts if lo <= q < hi]
        proof["vectors"][p] = dict(address=q, offset=f[3], sha256=digest(b))
        bind(p, q, "bounded vector", opts)
    return roles, proof


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    all_frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    frames = {v: fr for v, fr in all_frames.items() if 0x162c3b0 <= v < 0x1678000}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    inputs = L["read_inputs"](base, frames, seeds)
    # Restrict the census to this region, including indirect witnesses.
    def body(v):
        require(v not in seeds, "measured entry used as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    definitions, _ = L["objects_by_name"](prior, directory)
    positions, hits, refs, witnesses = L["local_index"](frames, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    (owner, _), = hits[0x162c890]
    fn, = [f for f in owner.syms if f[2] == 103 and f[1] == 2]
    require(set(seeds) == {ENTRY} and fn[0].find("6Parser8_version") >= 0 and
            owner.symbol_bytes(fn) == inputs[ENTRY], "compiler version section")
    hits[ENTRY] = [(owner, fn)]
    roles, proof = predict(image, prior, directory, owner, fn, hits, positions,
                           refs, frames, all_frames, links)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        (o, s), = hits[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if n in roles:
                q, item = roles[n]
                evidence.append(item.copy())
            elif k in (2, 4) and len(definitions[n]) == 1 and len(positions[n]) == 1:
                q, = positions[n]
                method = "compiler section"
                evidence.append(dict(method=method, length=frames[q]["end"]-q))
            else:
                require(len(refs[k, n]) == 1, f"unresolved {p} {k} {n}")
                q, = refs[k, n]
                callers = refs[k, n][q]
                if (k, n) not in reference_ids:
                    reference_ids[k, n] = len(references)
                    references.append(dict(kind=k, name=n, address=q, sites=callers))
                evidence.append(dict(method="disjoint compiler references", index=reference_ids[k, n]))
                used.update(t for t, offset in callers)
            bindings.append(q)
        code = link(v, inputs[v], fields, bindings)
        plans[v] = o, s, fields, bindings, evidence, code

    outputs, sources, records = bytearray(), bytearray(), []
    for v, (o, s, fields, slots, evidence, code) in plans.items():
        r = seeds[v]
        target = prior["read_va"](image, v, r["length"])
        require(code == target and prior["read_va"](image, v+1, len(code)) != code,
                f"unmasked comparison {v:x}")
        controls = []
        for i in range(len(slots)):
            alt = slots.copy()
            alt[i] += 8
            wrong = link(v, inputs[v], fields, alt)
            controls.append(sum(a != b for a, b in zip(target, wrong)))
        for i, ref in enumerate(evidence):
            if not ref.get("alternatives"):
                continue
            wrong_sites = []
            for q in ref["alternatives"]:
                alt = slots.copy()
                alt[i] = q
                wrong = link(v, inputs[v], fields, alt)
                wrong_sites.append(sum(a != b for a, b in zip(target, wrong)))
            require(all(wrong_sites), "same-source substitute")
            ref["wrong_alias_mismatches"] = wrong_sites
        require(controls and all(controls), "negative field control")
        variants = []
        for i, (p, k, a, n) in enumerate(fields):
            if k != 22:
                continue
            before = inputs[v][p-3:p+4]
            for label, word in (("unrelaxed", before), ("sign", relax(before, k, a, -slots[i])),
                                ("previous", relax(before, k, a, slots[i]-8))):
                alternative = code[:p-3]+word+code[p+4:]
                diff = sum(x != y for x, y in zip(alternative, target))
                require(diff, "TLS negative")
                variants.append(dict(offset=p, control=label, word=word.hex(), mismatches=diff))
        require(len(variants) == 6, "both TLS sites")
        proof["tls"]["controls"] = variants
        unwind = prior["profile"](image, frames[v], o, s, links)
        records.append(dict(id=r["id"], start=v, length=len(code), end=v+len(code), source_symbol=symbol(o, s),
                            dependency=r["dependency"], source_sha256=digest(inputs[v]),
                            sha256=digest(code), offset=len(outputs), source_offset=len(sources),
                            fields=fields, bindings=slots, references=evidence,
                            before_raw_equal_bytes=sum(a == b for a, b in zip(inputs[v], target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            section=s[2], source_candidates=len(hits[v]), unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": outputs,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    paths = parser.add_mutually_exclusive_group()
    paths.add_argument("--objects", type=Path)
    paths.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), image)
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
