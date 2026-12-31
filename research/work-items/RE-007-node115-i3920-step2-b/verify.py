#!/usr/bin/env python3
"""RE-007 #3920. Static #115 comparisons and independent Rust tests. MIT."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/i3920-step2-b"
BASE = "3cd8446c63d55ccd4a9908f5bf4388fc25984a79"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INPUTS = {
    "l1_map.rs": ("src/node115-base/src/l1_map.rs",
                  "92e1b4a9fc789ac6f75a1f50d034b079959c85fdbf2395e54ac895dcf24ac1e2"),
    "keys.rs": ("research/work-items/RE-001-i3920-hip3-check-and-subdeployers/subdeployers.rs",
                "c718e78ed2af9a07c9b9920e8098872e67a583e4dd3f65c3ce2032dab59e21f9"),
    "jem.rs": ("research/work-items/RE-001-node115-oracle-row-cleanup/cleanup.rs",
               "e5133baf1a7aab733d20a6918e5b257452c442df75fb655c62f9b777f1072c9a"),
    "oracle.tsv": ("research/work-items/RE-010-node115-sub-deployer-table-insert/oracle.tsv",
                   "5a4277465ffcee5bac3fe592d54d85ceb84a39a921343482a7a08bf49e4fce15"),
}
RUST = "rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes"
BUILD = RUST + " --crate-type=cdylib -Ccodegen-units=16 -Clinker=true -Csave-temps -Cllvm-args=-import-instr-limit=66 update.rs -o probe.so"
TEST = RUST + " -Ccodegen-units=1 --test update.rs -o tests"
APPLY, CHANGE, RETAIN, RING = 0x448cad0, 0x469e2e0, 0x3ce9710, 0x454e780
DROP, TREE, NEXT, CLEAN = 0x4590c70, 0x393fa50, 0x39094e0, 0x3935f50
FREE, RESUME, PANIC, FAIL = 0x64df4a0, 0x63f0a50, 0x64df730, 0x64df4c0
MSG, LOC, PATH = 0x457ee0, 0x648f380, 0x44f0e9
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
sha = lambda b: hashlib.sha256(b).hexdigest()
i32 = lambda b, off: struct.unpack_from("<i", b, off)[0]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def inputs():
    files = {k: (HERE/k).read_bytes() for k in ("update.rs", "cases.rs")}
    for name, (rel, digest) in INPUTS.items():
        path = ROOT/rel
        data = path.read_bytes() if path.exists() else b""
        if sha(data) != digest:
            data = subprocess.check_output(["git", "show", BASE+":"+rel], cwd=ROOT)
        check(sha(data) == digest, rel)
        if name == "keys.rs":
            data = data[data.index(b"/// Inner"):data.index(b"pub enum L1Map")]
        if name == "jem.rs":
            data = data.split(b"mod jem {\n")[1].split(b"\n}\n")[0]+b"\n"
        files[name] = data
    return files


def build(files, tests=False):
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        d = Path(tmp)
        for name, data in files.items():
            (d/name).write_bytes(data)
        env = dict(os.environ, TMPDIR=tmp, CARGO_NET_OFFLINE="true", RUSTUP_NO_UPDATE_CHECK="1")
        subprocess.run((TEST if tests else BUILD).split(), cwd=d, env=env, check=True)
        if tests:
            return subprocess.check_output(["./tests", "cases::", "--test-threads=1", "--nocapture"],
                                           cwd=d, env=env, text=True)
        return {f.name: f.read_bytes() for f in sorted(d.glob("probe.update.*rcgu.o"))}


def relas(e, sec):
    syms = e.get_section_by_name(".symtab")
    rel = e.get_section_by_name(".rela"+sec.name)
    for r in rel.iter_relocations() if rel else ():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or e.get_section(sym["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], r["r_addend"], name, sym


class Object:
    def __init__(self, objects):
        self.fn = {}
        for data in objects.values():
            e = ELFFile(io.BytesIO(data))
            for s in e.get_section_by_name(".symtab").iter_symbols():
                if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                    self.fn.setdefault(s.name, []).append((e, s))

    def find(self, needle):
        name, = [n for n in self.fn if needle in n]
        return self.read(name)

    def read(self, name):
        name = name.removeprefix(".text.")
        (e, s), = self.fn[name]
        sec = e.get_section(s["st_shndx"])
        check(not s["st_value"] and s["st_size"] == sec.data_size and
              sec.name == ".text."+name and sec["sh_flags"] & 4, name)
        return Function(e, sec, name)


class Function:
    def __init__(self, e, sec, name):
        self.elf, self.section, self.name = e, sec, name
        self.code = sec.data()
        self.rels = list(relas(e, sec))

    def child(self, obj, needle):
        n, = {r[3] for r in self.rels if needle in r[3]}
        return obj.read(n)

    def raw(self):
        return dict(symbol=self.name, length=len(self.code), sha256=sha(self.code),
                    hex=self.code.hex(), rela=[r[:4] for r in self.rels])


class Node:
    def __init__(self):
        self.data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
        check(sha(self.data) == SHA, "node #115 SHA-256")
        self.e = ELFFile(io.BytesIO(self.data))
        self.sec = {s.name: s for s in self.e.iter_sections()}
        self.h = self.sec[".eh_frame_hdr"]["sh_addr"]
        head = self.read(".eh_frame_hdr", self.h, 12)
        check(head[:4] == bytes.fromhex("011b033b") and
              self.h+4+i32(head, 4) == self.sec[".eh_frame"]["sh_addr"], "FDE hdr")
        self.count = i32(head, 8)
        self.refs = {}
        slots = {0x64e7c68: APPLY, FREE: 0x635de30, PANIC: 0x1680e60, FAIL: 0x1680cab,
                 LOC: PATH, 0x64efa28: 0x5cad7b0}
        r = self.sec[".rela.dyn"]
        for j, (slot, info, addr) in enumerate(struct.iter_unpack("<QQq", r.data())):
            if slot in slots:
                check(slot not in self.refs and info == 8 and addr == slots[slot], "RELATIVE")
                self.refs[slot] = dict(va=r["sh_addr"]+24*j, addend=addr)
        check(self.refs.keys() == slots.keys(), "dynamic bindings")
        stub = self.read(".plt", RESUME, 16)
        check(stub[:2] == b"\xff\x25", "resume PLT")
        r = self.sec[".rela.plt"]
        jump, = [x for x in r.iter_relocations() if x["r_offset"] == RESUME+6+i32(stub, 2)]
        check(jump["r_info_type"] == 7 and self.e.get_section(r["sh_link"]).get_symbol(
              jump["r_info_sym"]).name == "_Unwind_Resume", "resume import")
        self.plt = dict(va=RESUME, stub=stub.hex(), slot=jump["r_offset"], symbol="_Unwind_Resume")

    def read(self, sec, va, n):
        s = self.sec[sec]
        delta = va-s["sh_addr"]
        check(0 <= delta <= s["sh_size"]-n and s["sh_type"] != "SHT_NOBITS", sec)
        pos = s["sh_offset"]+delta
        return self.data[pos:pos+n]

    def frame(self, start):
        lo, hi = 0, self.count
        while lo < hi:
            m = (lo+hi)//2
            row = self.read(".eh_frame_hdr", self.h+12+8*m, 8)
            pc = self.h+i32(row, 0)
            if pc < start:
                lo = m+1
            elif pc > start:
                hi = m
            else:
                f = self.h+i32(row, 4)
                size = i32(self.read(".eh_frame", f, 4), 0)+4
                b = self.read(".eh_frame", f, size)
                check(f+8+i32(b, 8) == start and i32(b, 12) > 0, "FDE")
                return dict(start=start, end=start+i32(b, 12), fde=f, cie=f+4-i32(b, 4),
                            index=m, fde_hex=b.hex(), header=row.hex())
        raise ValueError(f"missing FDE {start:#x}")

    def extent(self, va):
        frame = self.frame(va)
        b = self.read(".text", va, frame["end"]-va)
        frame["sha256"] = sha(b)
        return frame, b


def decode(va, data):
    ins = {pc: (n, op, args) for pc, n, op, args in CS.disasm_lite(data, va)}
    check(sum(x[0] for x in ins.values()) == len(data), "partial decode")
    return ins


def edge(node, va, site, dest, indirect=False):
    f, code = node.extent(va)
    n, op, _ = decode(va, code)[site]
    b = code[site-va:site-va+n]
    check(op == "call" and b[:-4] == (b"\xff\x15" if indirect else b"\xe8")
          and site+n+i32(b, n-4) == dest, "call binding")
    return dict(caller=f, site=site, instruction=b.hex(), destination=dest)


def uleb(b, pos):
    val = shift = 0
    while True:
        byte = b[pos]
        pos += 1
        val |= (byte & 127) << shift
        if byte < 128:
            return val, pos
        shift += 7


def metadata(node, fn, frame):
    e, fva = fn.elf, frame["fde"]
    eh = e.get_section_by_name(".eh_frame")
    rel = {o: (k, a, n) for o, k, a, n, _ in relas(e, eh)}
    ref, = [o for o in rel if rel[o] == (2, 0, fn.section.name)]
    pos = ref-8
    data = eh.data()
    raw = data[pos:pos+4+i32(data, pos)]
    ci = pos+4-i32(raw, 4)
    cie = data[ci:ci+4+i32(data, ci)]
    check(len(cie) == 32 and cie[9:14] == b"zPLR\0" and
          rel[ci+19] == (2, 0, "DW.ref.rust_eh_personality"), "CIE")
    slot = e.get_section_by_name(".data.DW.ref.rust_eh_personality")
    check(slot.data() == bytes(8) and [r[:4] for r in relas(e, slot)] ==
          [(0, 1, 0, "rust_eh_personality")], "personality")
    placed_cie = bytearray(cie)
    struct.pack_into("<i", placed_cie, 19, 0x64efa28-frame["cie"]-19)
    check(placed_cie == node.read(".eh_frame", frame["cie"], len(cie)), "CIE placement")
    table = e.get_section_by_name(".gcc_except_table."+fn.name)
    check([o-pos for o in sorted(rel) if pos <= o < pos+len(raw)] == [8, 17]
          and rel[pos+17] == (2, 0, table.name) and not list(relas(e, table))
          and raw[16] == 4, "FDE relocations")
    lsda = fva+17+i32(bytes.fromhex(frame["fde_hex"]), 17)
    placed = bytearray(raw)
    struct.pack_into("<Ii", placed, 4, fva+4-frame["cie"], frame["start"]-fva-8)
    struct.pack_into("<i", placed, 17, lsda-fva-17)
    check(placed.hex() == frame["fde_hex"], "placed FDE")
    t = table.data()
    check(t == node.read(".gcc_except_table", lsda, len(t)), "LSDA")
    p = 2
    if t[1] != 255:
        _, p = uleb(t, p)
    check(t[0] == 255 and t[p] == 1, "call-site encoding")
    length, p = uleb(t, p+1)
    stop = p+length
    ins = decode(0, fn.code)
    bounds = set(ins) | {len(fn.code)}
    sites = []
    while p < stop:
        start, p = uleb(t, p)
        size, p = uleb(t, p)
        pad, p = uleb(t, p)
        action, p = uleb(t, p)
        check({start, start+size, pad} <= bounds, "landing pad boundary")
        calls = [off for off, (n, op, _) in ins.items()
                 if op == "call" and start <= off+n-1 < start+size]
        sites.append(dict(start=start, end=start+size, pad=pad, action=action, calls=calls))
    check(p == stop, "LSDA end")
    if frame["start"] == APPLY:
        check([(s["calls"], s["pad"]) for s in sites[:3]] ==
              [([0x76], 0x251), ([0x1b0], 0x21b), ([0x1e4], 0x216)], "assignment unwind")
    return dict(fde_raw=raw.hex(), cie_raw=cie.hex(), cie_placed=placed_cie.hex(),
                lsda=lsda, lsda_hex=t.hex(), sites=sites)

# Placement inputs fixed independently of the comparison bytes. Keep two different
# target copies of truncate::Dropper distinct even when LLVM shares one definition.
TARGETS = {
    APPLY: [CHANGE, FREE, DROP, FREE, TREE, FREE, FREE, RESUME],
    RING: [NEXT]*3 + [MSG, LOC, PANIC, CLEAN, FAIL, CLEAN, 0x45312d0,
                      RESUME, FAIL, FAIL, CLEAN, FAIL],
    DROP: [NEXT, NEXT, CLEAN, FAIL, CLEAN, 0x4532fb0, RESUME, FAIL, FAIL],
    CLEAN: [NEXT],
    0x45312d0: [NEXT, CLEAN, RESUME, FAIL],
    0x4532fb0: [NEXT, CLEAN, RESUME, FAIL],
}
ROLES = {
    CHANGE: (4, "7changed17"), FREE: (9, "_rjem_sdallocx"), DROP: (4, "VecDeque"),
    TREE: (4, "btree..map..IntoIter"), RESUME: (4, "_Unwind_Resume"),
    NEXT: (4, "10dying_next17"), MSG: (2, ".Lanon"), LOC: (2, ".data.rel.ro."),
    PANIC: (9, "9panicking5panic"), FAIL: (9, "16panic_in_cleanup"),
    CLEAN: (4, "BTreeMap"), 0x45312d0: (4, "truncate..Dropper"),
    0x4532fb0: (4, "truncate..Dropper"),
}


def references(node, fn):
    msg, location = [r[-1] for r in fn.rels if r[1] == 2]
    sec = fn.elf.get_section(location["st_shndx"])
    loc = sec.data()
    path_rel, = relas(fn.elf, sec)
    check(path_rel[:3] == (0, 1, 0) and not location["st_value"], "Location ABS64")
    literal = b"assertion failed: i < self.len()"
    path = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/vec_deque/mod.rs"
    for sym, addr, expected in [(msg, MSG, literal), (path_rel[-1], PATH, path)]:
        off = sym["st_value"]
        data = fn.elf.get_section(sym["st_shndx"]).data()[off:off+len(expected)]
        check(data == expected == node.read(".rodata", addr, len(data)), "panic data")
    check(loc == struct.pack("<QQII", 0, len(path), 971, 9) ==
          node.read(".data.rel.ro", LOC, 24), "panic Location")
    return dict(message=literal.decode(), location=loc.hex(), path=path.decode())


def compare(node, fn, va, obj, controls=False):
    f, target = node.extent(va)
    code = fn.code
    check(len(code) == len(target), "unequal extent")
    ins = decode(va, target)
    mask, fields, slots = set(), [], []
    for (offset, k, add, name, sym), dest in zip(fn.rels, TARGETS[va], strict=True):
        kind, role = ROLES[dest]
        check(k == kind and role in name and add == -4 and code[offset:offset+4] == bytes(4),
              f"RELA {offset} {name}")
        if k == 4 and dest != RESUME:
            child = obj.read(name)
            if dest in (DROP, TREE, CLEAN):
                check("4drop17" in child.name, "drop function")
        pc, = [pc for pc, (n, _, _) in ins.items() if pc+n == va+offset+4]
        size, op, args = ins[pc]
        check((k == 4 and op == "call" and size == 5) or
              (k == 9 and op == "call" and size == 6 and "rip" in args) or
              (k == 2 and op == "lea" and "rip" in args), "operand boundary")
        mask.update(range(offset, offset+4))
        fields.append(dict(offset=offset, type=k, addend=add))
        slots.append(dict(site=hex(pc), destination=hex(dest), instruction=op+" "+args,
                          symbol=name, offset=offset, field=target[offset:offset+4].hex()))

    def place(b, destinations):
        check(len(b) == len(target), "extent")
        out = bytearray(b)
        for field, dest in zip(fields, destinations, strict=True):
            i = field["offset"]
            check(out[i:i+4] == bytes(4), "nonzero RELA input")
            struct.pack_into("<i", out, i, dest+field["addend"]-va-i)
        return bytes(out)

    def accept(b, expected, destinations):
        try:
            return place(b, destinations) == expected
        except ValueError:
            return False

    dests = TARGETS[va]
    raw_diff = [j for j in range(len(code)) if code[j] != target[j]]
    check(len(mask) == len(dests)*4 and not set(raw_diff)-mask, "non-field difference")
    placed = place(code, dests)
    check(placed == target, "placed difference")
    result = dict(frame=f, raw=fn.raw(), target_hex=target.hex(), placed_hex=placed.hex(),
                  raw_diff=raw_diff, raw_equal=len(code)-len(raw_diff),
                  outside_fields=len(code)-len(mask), relocations=fields, operands=slots)
    if controls:
        result["unwind"] = metadata(node, fn, f)
        for i in range(len(code)):
            for side in (0, 1):
                args = [code, target]
                b = bytearray(args[side])
                b[i] ^= 1
                args[side] = b
                check(not accept(*args, dests), "undetected code change")
        for bad in (code[:-1], code+b"\0", code[1:]+b"\0"):
            check(not accept(bad, target, dests), "bad source extent or start")
        for bad in (target[:-1], target+b"\0", node.read(".text", va+1, len(code))):
            check(not accept(code, bad, dests), "bad target extent or start")
        for i, d in enumerate(dests):
            redirected = dests.copy()
            redirected[i] = {CHANGE: RETAIN, TREE: DROP, DROP: TREE, FREE: FAIL,
                             0x45312d0: 0x4532fb0, NEXT: 0x3904070}.get(d, d+1)
            check(not accept(code, target, redirected), "redirected destination")
            check(not accept(code, target, dests[:i]+dests[i+1:]), "omitted field")
        result["controls"] = dict(rejected_bit_flips=len(code)*2, rejected_bounds=6,
                                  rejected_redirects=len(dests), rejected_omissions=len(dests))
    return result


def candidate(row, offset):
    start = row["frame"]["start"]
    is_apply = start == APPLY
    directory = HERE.relative_to(ROOT).as_posix()
    evidence = directory+"/records.json"
    data = dict(id=f"node115-i3920-sub-deployers-{start:x}", target="node115",
                start=start, end=row["frame"]["end"],
                label=("HIP-3 setSubDeployers apply to clearinghouse row (0x448cad0)" if is_apply else
                       "alloc VecDeque::retain_mut for nonempty sub-deployer sets (0x454e780)"),
                component="dex-registry" if is_apply else "foundation",
                source_kind="first-party clean-room rebuild" if is_apply else "sysroot-crate rebuild (rustc 1.95.0)",
                target_body_sha256=row["frame"]["sha256"],
                source=dict(path=directory+"/bodies.bin", encoding="binary", offset=offset,
                            length=row["raw"]["length"], body_sha256=row["raw"]["sha256"]),
                boundary_basis="Complete #115 .text FDE and equal-length rustc 1.95.0 STT_FUNC",
                evidence=evidence, relocations=dict(path=evidence, pointer=["windows", int(not is_apply), "relocations"]))
    if not is_apply:
        data["dependency"] = "rust-alloc"
    return data


def examine(obj, node):
    a = obj.find("apply")
    loop = a.child(obj, "7changed17")
    retain = loop.child(obj, "6retain17")
    ring = retain.child(obj, "10retain_mut17")
    drop = a.child(obj, "VecDeque")
    tree = a.child(obj, "IntoIter")
    check(ring.child(obj, "Dropper").name == drop.child(obj, "Dropper").name, "shared dropper")
    support = [(DROP, drop), (CLEAN, ring.child(obj, "BTreeMap")),
               (0x45312d0, ring.child(obj, "Dropper")), (0x4532fb0, drop.child(obj, "Dropper"))]
    xrefs = [edge(node, st, site, 0x64e7c68, True) for st, site in
             [(0x2c47660, 0x2c4a7ef), (0x55aca20, 0x55afbcd), (0x55b2720, 0x55b58cd)]]
    xrefs += [edge(node, st, site, dest) for st, site, dest in [
        (APPLY, 0x448cb46, CHANGE), (CHANGE, 0x469e7a4, RETAIN), (RETAIN, 0x3ce976c, RING),
        (CHANGE, 0x469eaa3, DROP), (CHANGE, 0x469eadd, TREE)]]
    rows = [compare(node, a, APPLY, obj, True), compare(node, ring, RING, obj, True)]
    gaps = []
    for va, fn in [(CHANGE, loop), (RETAIN, retain), (TREE, tree), (NEXT, ring.child(obj, "dying_next"))]:
        frame, data = node.extent(va)
        gap = dict(frame=frame, raw=fn.raw(), target_hex=data.hex())
        if len(data) == len(fn.code):
            # These offsets describe the object only. They are not accepted masks.
            gap["diffs"] = [i for i, b in enumerate(fn.code) if b != data[i]]
            offsets = {j for o, *_ in fn.rels for j in range(o, o+4)}
            gap["diffs_outside_object_fields"] = sorted(set(gap["diffs"])-offsets)
        gaps.append(gap)
    return dict(target_sha256=SHA, base=BASE, windows=rows, incoming=xrefs,
                support_only=[compare(node, fn, va, obj) for va, fn in support],
                unmatched=gaps, relatives=node.refs, resume=node.plt, data=references(node, ring))


def main():
    check(sys.argv[1:] in ([], ["--emit"]), "usage: verify.py [--emit]")
    WORK.mkdir(parents=True, exist_ok=True)
    # Limit all compiler subprocesses to one available CPU. No captures are run.
    allowed = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {allowed[os.getpid() % len(allowed)]})
    print("RE-007 #3920 step2-b Linux x86-64 node #115", SHA)
    print("python3 -B", HERE.relative_to(ROOT)/"verify.py")
    print("Python", sys.version.split()[0], "pyelftools", elftools.__version__,
          "Capstone", capstone.__version__)
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "rustc")
    print(version.strip())
    files = inputs()
    node = Node()
    print("Two serial clean builds:", BUILD, flush=True)
    first = build(files)
    check(first and first == build(files), "non-reproducible update objects")
    print("identical crate objects", len(first))
    report = examine(Object(first), node)
    report.update(inputs={name: sha(b) for name, b in files.items()},
                  objects={name: sha(b) for name, b in first.items()}, command=BUILD)
    for row in report["windows"]+report["support_only"]:
        f, n = row["frame"], row["raw"]["length"]
        print(f'{f["start"]:#x}..{f["end"]:#x}', "candidate" if "controls" in row else "support",
              f'raw {row["raw_equal"]}/{n}', "fields", len(row["relocations"]),
              "outside fields equal", row["outside_fields"], "placed equal", n)
        if "controls" in row:
            u = row["unwind"]
            print("  placed CIE/FDE and raw LSDA agree", hex(f["cie"]), hex(f["fde"]), hex(u["lsda"]))
            print(" ", row["controls"])
    for gap in report["unmatched"]:
        f = gap["frame"]
        print("unmatched", hex(f["start"]), gap["raw"]["length"], "vs", f["end"]-f["start"],
              "differences outside object fields", len(gap["diffs_outside_object_fields"])
              if "diffs_outside_object_fields" in gap else "unaligned")
    # Use the same code generation inputs for a direct-assignment baseline.
    old = b"let updated = changed(&schema.table, &items, owner)?;\n    schema.table = updated;"
    check(files["update.rs"].count(old) == 1, "baseline source")
    direct = files["update.rs"].replace(old, b"schema.table = changed(&schema.table, &items, owner)?;")
    baseline = Object(build(dict(files, **{"update.rs": direct}))).find("apply")
    check(len(baseline.code) != len(node.extent(APPLY)[1]), "direct assignment control")
    report["baseline"] = dict(source_sha256=sha(direct), raw=baseline.raw())
    print("direct assignment control, same flags:", len(baseline.code), "vs 634, extent mismatch")
    print(TEST, flush=True)
    print("./tests cases:: --test-threads=1 --nocapture")
    log = build(files, tests=True)
    check("3 passed; 0 failed" in log, "test coverage")
    print(log.strip())
    rows = report["windows"]
    candidate_rows = [candidate(rows[0], 0), candidate(rows[1], rows[0]["raw"]["length"])]
    for name, value in [
        ("records.json", report),
        ("candidates.json", dict(schema_version=1, windows=candidate_rows)),
        ("bodies.bin", b"".join(bytes.fromhex(row["raw"]["hex"]) for row in rows)),
    ]:
        data = value if isinstance(value, bytes) else (json.dumps(value, indent=2, sort_keys=True)+"\n").encode()
        if sys.argv[1:]:
            (WORK/name).write_bytes(data)
        else:
            check((HERE/name).read_bytes() == data, name+" differs from fresh output")
        print(name, len(data), sha(data))
    print("PASS. One dex-registry candidate and one separate rust-alloc candidate. No gate request.")


if __name__ == "__main__":
    main()
