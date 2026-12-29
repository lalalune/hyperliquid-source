#!/usr/bin/env python3
"""RE-009 #3910. Rebuild both L4 selectors offline and predict their 21 operands."""
from collections import defaultdict
from pathlib import Path
import argparse
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
sys.path[:0] = [str(ITEMS / "RE-009-node115-i3910-pair-b"), str(ROOT / "tools")]
import verify as frame
from fde_extents import eh_frame_records

check, sha = frame.check, frame.sha
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PAIR = ITEMS / "RE-009-i3910-selector-pair"
UPSTREAM = "RE-009-i3910-storage-dec24-snapshot-"
SOURCE = ITEMS / (UPSTREAM + "convert") / "harness"
# The earlier tikv probe anchors ABI roles and independent, disjoint helper shapes.
# No target bindings from its records participate in placement.
INPUT = {
    PAIR / "records.json": "2404a25254b324b87e36772c17f9cc4819a075049a49dec3044f3a0ae82f09fb",
    PAIR / "rebuilt.hex": "c5c7c9ac107e5f114c7b4b44449ddffb25888852c10f2da6e327e7d794c97097",
    SOURCE / "conv.rs": "cb1c46a821861bbc5f02f838b7bad831d5477bf3f183fd7556af0ba7af164e36",
    SOURCE / "jem_shim.rs": "6cca2b1592daf218296c31faa7be09cc75aea3cc6dd47a269bf5c1fdbe34c770",
    SOURCE / "lib.rs": "985f98657859f62332b14592e8b3306a33570657453d5deb96c57d76b6c00e15",
}
SELECTORS = {
    0x22b6070: ("wide", "convert", 421, "1REB4_"),
    0x22b6220: ("narrow", "inplace", 609, "4NodeEB4_"),
}
# Prior independently linked library bodies, outside the tested selectors.
LIBS = {
    "_rjem_malloc": ("RE-002-node115-jemalloc-source-link/linked-code.bin", 50066, 194, 0x6355830,
                     "72c29274a75359df7c598d254d102cbab84f51d359256facb415bb90bffec5af"),
    "handle_error": ("RE-001-node115-reserve-growth/linked.bin", 67, 21, 0x141e264,
                     "0ebfd9ba496f95eb3b50668da6bdfb6f60cdfea033bc8736545f457d87a46af0"),
    "panic_in_cleanup": ("RE-002-node115-sysroot-call-link/linked-code.bin", 3181, 20, 0x1680cab,
                         "7604c0d4f26a7d70e59c5dcb8a39928bfd7207a5d4439d91d8fb1e50be9846e7"),
    "rust_eh_personality": ("RE-002-node115-std-vtable-link/linked-code.bin", 4788, 1439, 0x5cad7b0,
                            "fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677"),
    "reserve": ("RE-002-node115-sort-reverse-link/linked-code.bin", 2354, 142, 0x231e050,
                "7b5b854d582267ec58848028410466269d55ee53fc950f2551acf0a9dffbb484"),
}
DUMP = shutil.which("gobjdump") or "objdump"


def one(values):
    val, = values
    return val


def i32(raw, p):
    return struct.unpack_from("<i", raw, p)[0]


def rip(pc, raw, p):
    return pc + p + 4 + i32(raw, p)


def disasm(raw):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "code"
        path.write_bytes(raw)
        s = subprocess.check_output([DUMP, "-D", "-b", "binary", "-m", "i386:x86-64",
                                     "--no-show-raw-insn", path], text=True)
    result = {int(p, 16): op for p, op in re.findall(r"(?m)^\s*([0-9a-f]+):\s*(\w+)", s)}
    check(0 in result and "(bad)" not in s, "incomplete decode")
    return result


def compile_pair(out):
    flags = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
             "-Csymbol-mangling-version=v0", "-Awarnings"]
    version = subprocess.check_output(flags[:2] + ["-vV"], text=True)
    check("rustc 1.95.0 (59807616e" in version and "host: x86_64-unknown-linux-gnu" in version,
          "rustc host/version")
    print(version.strip())
    args = []
    for name, file in (("jem_shim", "jem_shim.rs"), ("size_model", "lib.rs")):
        lib = out / ("lib" + name + ".rlib")
        subprocess.run(flags + ["--crate-type=rlib", "--crate-name=" + name, "-Cembed-bitcode=yes",
                                "-o", lib, (SOURCE / file).relative_to(ROOT)], cwd=ROOT, check=True)
        args.extend(["--extern", f"{name}={lib}"])
    subprocess.run(flags + ["--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Ccodegen-units=3",
                            "-Csave-temps", *args, "--out-dir", out, (SOURCE / "conv.rs").relative_to(ROOT)],
                   cwd=ROOT, check=True)
    return [frame.Elf(f.read_bytes(), 1) for f in sorted(out.glob("app.app.*.rcgu.o"))]


def role(sym):
    if sym in ("memcpy", "_Unwind_Resume", "_rjem_malloc"):
        return sym
    if sym == "malloc":
        return "_rjem_malloc"  # shim ABI role, checked against the tikv probe below
    patterns = {"handle_error": "7raw_vec12handle_error", "panic_in_cleanup": "16panic_in_cleanup",
                "reserve": "21do_reserve_and_handle", "drop_source": "4Drop4drop", "fold": "4fold",
                "drop_destination": "24InPlaceDstDataSrcBufDrop", "drop_prefix": "11InPlaceDrop",
                "drop_wide": "3vec3VecINt", "drop_record": "13drop_in_placeNt"}
    return one(k for k, pattern in patterns.items() if pattern in sym)


class Selector:
    def __init__(self, pc, objs, old, linked):
        key, stem, n, suffix = SELECTORS[pc]
        obj, section = one((o, s) for o in objs for s in o.names if s.startswith(".text._R")
                           and "7convert4conv" in s and s.endswith(suffix) and o.sec[s][2] == n)
        self.name, self.obj = section[6:], obj
        obj.function(self.name, n)
        self.raw = obj.get(section)
        check(self.raw == (ITEMS / (UPSTREAM + stem) / "bodies.bin").read_bytes(), "upstream body")
        self.rels = list(obj.rels(section))
        self.lsda = obj.get(".gcc_except_table." + self.name)
        self.ins = disasm(self.raw)
        v = old[key]
        self.other = linked[v["source_offset"]:v["source_offset"] + n]
        check(sha(self.other) == v["source_body_sha256"], "independent source")
        check(len(v["relocations"]) == len(self.rels) == (10 if key == "wide" else 11), "field count")
        for (p, k, sym, a), r in zip(self.rels, v["relocations"]):
            label = role(sym)
            check(a == -4 and (p, k, label) == (r["offset"], r["type"], role(r["symbol"])),
                  "tikv and shim roles")
            check(k == (9 if label in LIBS.keys() - {"reserve"} or label == "memcpy" else 4),
                  "relocation type")
            check(self.raw[p:p+4] == bytes(4), "nonzero RELA input")
            if label == "_rjem_malloc":
                check(r["symbol"] == "_rjem_malloc" and sym == "malloc", "allocation probe ABI")
            op = b"\x48\x8b\x1d" if label == "memcpy" else (b"\xff\x15" if k == 9 else b"\xe8")
            check(self.raw[p-len(op):p] == op and self.ins[p-len(op)] == ("mov" if label == "memcpy" else "call"),
                  "operand opcode")
        fields = {p+i for p, *_ in self.rels for i in range(4)}
        check(len(fields) == 4*len(self.rels) and
              all(i in fields or a == b for i, (a, b) in enumerate(zip(self.raw, self.other))),
              "tikv selector instructions")


def bindings(elf, fdes, old):
    """The image supplied here has no text at either selector."""
    by_size = defaultdict(list)
    extent = {}
    for f in fdes:
        a = f["start"]
        n = f["end"] - a
        by_size[n].append(a)
        extent[a] = n
    relative = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get(".rela.dyn")) if info == 8}
    check(not set(SELECTORS).intersection(relative.values()), "extra data pointer")
    addr, evidence, calls = {}, {}, []
    for k, (path, off, n, a, h) in LIBS.items():
        linked = (ITEMS / path).read_bytes()[off:off+n]
        check(len(linked) == n and sha(linked) == h and elf.va(".text", a, n) == linked, k)
        check(extent.get(a) == n, "library extent " + k)
        addr[k] = a if k == "reserve" else one(p for p, v in relative.items() if v == a)
        evidence[k] = dict(va=hex(a), length=n, file=path, offset=off, sha256=h)
    addr["memcpy"] = one(p for p, k, s, d in elf.rels(".dyn") if (k, s, d) == (6, "memcpy", 0))
    slot = one(p for p, k, s, d in elf.rels(".plt") if (k, s, d) == (7, "_Unwind_Resume", 0))
    start, _, size = elf.sec[".plt"]
    addr["_Unwind_Resume"] = one(p for p in range(start, start+size, 16)
                                 if elf.va(".plt", p, 2) == b"\xff\x25"
                                 and rip(p, elf.va(".plt", p, 6), 2) == slot)

    # Never consume prior target addresses or a previous selector's call fields.
    shapes = {}
    for v in old.values():
        for k, aux in v["helpers"].items():
            raw = bytes.fromhex(aux["body"])
            fields = [r["offset"] for r in aux["relocations"]]
            mask = {p+i for p in fields for i in range(4)}
            check(len(mask) == 4 * len(fields) and max(mask) < len(raw), "helper fields")
            candidates = []
            for a in by_size[len(raw)]:
                t = elf.va(".text", a, len(raw))
                if all(i in mask or x == y for i, (x, y) in enumerate(zip(raw, t))):
                    candidates.append(a)
            if k in shapes:
                check(shapes[k]["candidates"] == candidates, "shared helper")
            shapes[k] = dict(symbol=aux["symbol"], size=len(raw), comparison_exclusions=fields,
                             candidates=candidates, helper_sha256=sha(raw))

    def edge(a, p, n):
        check(extent[a] == n, "caller extent")
        t = elf.va(".text", a, n)
        check(disasm(t)[p] == "call" and t[p] == 0xe8, "direct call")
        dest = rip(a, t, p+1)
        calls.append(dict(caller=hex(a), site=hex(a+p), destination=hex(dest)))
        return dest

    for k in ("fold", "drop_prefix", "drop_destination", "copy168", "copy176"):
        addr[k] = one(shapes[k]["candidates"])
    witnesses = {
        "drop_source": [(addr["fold"], p, 403) for p in (0x156, 0x180)],
        "drop_record": [(addr["drop_prefix"], p, 143) for p in (0x3e, 0x6b)],
        "drop_wide": [(w, 0x754, 2099) for w in (0x22b6490, 0x22b7d50)],
        "reserve": [(w, 0x139, 367) for w in (0x22b8590, 0x22b8c90)],
    }
    for k, rows in witnesses.items():
        choices = {edge(*r) for r in rows}
        check(len(choices) == 1 and choices.issubset(shapes[k]["candidates"]), "ambiguous " + k)
        if k in addr:
            check(addr[k] in choices, "linked helper conflict")
        addr[k] = one(choices)
    for p in (0x40, 0x8f):
        check(edge(addr["drop_source"], p, 194) == addr["drop_record"], "source record copy")
    for w in (168, 176):
        a = addr["copy"+str(w)]
        check(rip(a, elf.va(".text", a, 20), 11) == addr["memcpy"], "callback slot")
    return addr, dict(helpers=shapes, disjoint_calls=calls, libraries=evidence, resume_slot=hex(slot),
                      bindings={k: hex(v) for k, v in addr.items()})


def relocated(raw, fields):
    test = bytearray(raw)
    for off, value in fields.items():
        struct.pack_into("<i", test, off, value)
    return bytes(test)


def predict(elf, selectors, fdes, cies, addr):
    hdr = elf.get(".eh_frame_hdr")
    base = elf.sec[".eh_frame_hdr"][0]
    check(hdr[:4] == b"\x01\x1b\x03\x3b" and i32(hdr, 8) == len(fdes), "header size")
    idx = {base+p: base+f for p, f in struct.iter_unpack("<ii", hdr[12:]) if base+p in selectors}
    check(idx.keys() == selectors.keys(), "header entries")
    # Physical neighbor, independent of both held-out FDE -> LSDA pointers.
    pos = one(i for i, row in enumerate(fdes) if row["fde"] == max(idx.values()))
    outside = fdes[pos+1]
    check(outside["start"] == 0x22b6490 and outside["lsda"], "next outside table")
    cursor = outside["lsda"]
    plan = {}
    for pc in sorted(idx, key=idx.get, reverse=True):
        s = selectors[pc]
        cursor -= len(s.lsda)
        obj, name, fde = s.obj, s.name, idx[pc]
        text = ".text." + name
        eh, rels = obj.get(".eh_frame"), list(obj.rels(".eh_frame"))
        f = one(p-8 for p, _, sym, _ in rels if sym == text)
        c = f+4-i32(eh, f+4)
        cf, ff = frame.record(eh, c), frame.record(eh, f)
        check([r for r in rels if c <= r[0] < c+len(cf) or f <= r[0] < f+len(ff)] ==
              [(c+19, 2, frame.DW, 0), (f+8, 2, text, 0), (f+17, 2, ".gcc_except_table."+name, 0)]
              and list(obj.rels(".data."+frame.DW)) == [(0, 1, "rust_eh_personality", 0)],
              "unwind relocations")
        personality = addr["rust_eh_personality"]
        cie = one(a for a in cies if relocated(cf, {19: personality-a-19}) ==
                  elf.va(".eh_frame", a, len(cf)))
        fields = {p: addr[role(sym)]+add-pc-p for p, _, sym, add in s.rels}
        plan[pc] = {"body": (pc, s.raw, fields),
                    "cie": (cie, cf, {19: personality-cie-19}),
                    "fde": (fde, ff, {4: fde+4-cie, 8: pc-fde-8, 17: cursor-fde-17}),
                    "lsda": (cursor, s.lsda, {})}
    return plan, {k: hex(outside[k]) for k in ("start", "fde", "lsda")}


def ownership(elf, addr, fdes):
    """Validate the direct Info API path independently of placement and registry labels."""
    registry = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["windows"]
    owners = {w["start"]: w for w in registry if w["target"] == "node115" and w["component"] == "info-api"}
    ends = {r["start"]: r["end"] for r in fdes}
    relative = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get(".rela.dyn")) if info == 8}
    source = b"info_server/src/save_l4_snapshots.rs"
    routes = []
    expect = []
    for selector, width, offset, loc_site, column in ((0x22b6070, 176, 0x5c, 0xf6, 80),
                                                     (0x22b6220, 168, 0x11d, 0x14b, 45)):
        for root in (0x273bb10, 0x273bd20):
            dispatcher = elf.va(".text", root, 521)
            check(dispatcher[offset:offset+3] == b"\x4c\x8d\x15" and
                  dispatcher[loc_site:loc_site+3] == b"\x48\x8d\x0d", "callback/source LEA")
            callback, location = (rip(root, dispatcher, j+3) for j in (offset, loc_site))
            check(callback == addr["copy"+str(width)], "callback selection")
            check(elf.va(".rodata", relative[location], len(source)) == source and
                  struct.unpack("<QII", elf.va(".data.rel.ro", location+8, 16)) == (len(source), 51, column),
                  "L4 source location")
            p = offset + 0x23
            check(dispatcher[p-5:p+1].hex() == "4152415653e8" and disasm(dispatcher)[p] == "call",
                  "third stack argument")
            w = rip(root, dispatcher, p+1)
            worker = elf.va(".text", w, 2099)
            for start, raw in ((root, dispatcher), (w, worker)):
                check(ends[start] == owners[start]["end"] == start + len(raw) and
                      sha(raw) == owners[start]["target_body_sha256"], "info-api boundary and digest")
            check(worker[:17].hex() == "554157415641554154534881eca8020000" and
                  worker[0x1cc:0x1d7].hex() == "488b9c24f00200004889d9" and
                  worker[0x1ef:0x1f2].hex() == "4889d9" and worker[0x27e:0x286].hex() == "488b8c24f0020000",
                  "callback forwarding")
            sites, ins = [], disasm(worker)
            for q in (0x1d7, 0x1f2, 0x286):
                check(ins[q] == "call" and worker[q] == 0xe8 and rip(w, worker, q+1) == selector, "worker call")
                sites.append(hex(w+q))
                expect.append((w+q, selector))
            routes.append(dict(dispatcher=hex(root), source=source.decode(), location=hex(location),
                               line=51, column=column, callback=hex(callback), width=width,
                               worker=hex(w), selector=hex(selector), calls=sites))
    text = elf.get(".text")
    base = elf.sec[".text"][0]
    actual = []
    for m in re.finditer(rb"[\xe8\xe9]", text):
        p = m.start()
        if p+5 <= len(text):
            dest = rip(base, text, p+1)
            if dest in SELECTORS:
                actual.append((base+p, dest))
    check(actual == sorted(expect), "unexplained direct caller")
    return routes


def call_rows(s, edges):
    rows = frame.sites(s.lsda, len(s.raw), s.ins)
    check(all(lo in s.ins and (hi in s.ins or hi == len(s.raw)) for lo, hi, _, _ in rows),
          "LSDA instruction boundaries")
    check({pad for _, _, pad, action in rows if action} ==
          {r["offset"]-2 for r in edges if r["role"] == "panic_in_cleanup"}, "panic landing pads")
    calls = {r["offset"]-(2 if r["kind"] == 9 else 1): (r["offset"]+3, r["role"])
             for r in edges if r["role"] != "memcpy"}
    if len(s.raw) == 609:
        for p in (0x8e, 0x115):
            check(s.raw[p:p+4].hex() == "ff542410", "projection call")
            calls[p] = p+3, "copy168"
        for p in (0xa4, 0xd7, 0xfd, 0x149):
            check(s.raw[p:p+2] == b"\xff\xd3", "memcpy indirect call")
            calls[p] = p+1, "memcpy"
    check(set(calls) == {p for p, op in s.ins.items() if op == "call"}, "unexplained call site")
    # The unwinder looks up the last byte before each return PC.
    return rows, [dict(offset=p, role=k, row=next((i for i, (a, b, _, _) in enumerate(rows)
                                                   if a <= end < b), None))
                  for p, (end, k) in sorted(calls.items())]


def compare(elf, plan, selectors, ev, addr, fdes):
    packed = bytearray()
    records = {}
    tested, wrong = 0, 0
    by_pc = {r["start"]: r for r in fdes}
    for pc, s in selectors.items():
        parts = plan[pc]
        t = by_pc[pc]
        check(t["end"] == pc+len(s.raw) and all(t[k] == parts[k][0] for k in ("fde", "cie", "lsda")),
              "parsed unwind identities")
        predictions = {}
        for k, (a, raw, fields) in parts.items():
            sec = {"body": ".text", "fde": ".eh_frame", "cie": ".eh_frame", "lsda": ".gcc_except_table"}[k]
            predictions[k] = frame.comparison(a, raw, elf.va(sec, a, len(raw)), fields)
        fields = parts["body"][2]
        linked = relocated(s.raw, fields)
        check(linked == relocated(s.other, fields), "tikv cross-check")
        edges = []
        for p, kind, sym, add in s.rels:
            k = role(sym)
            check(rip(pc, linked, p) == addr[k], "post-link target")
            # Try every other matching helper copy, then one other real symbol
            # for each operand. Leave all other fields untouched.
            alternatives = set(ev["helpers"].get(k, {}).get("candidates", [])) - {addr[k]}
            wrong += len(alternatives)
            alt = addr["handle_error" if k != "handle_error" else "_rjem_malloc"] if kind == 9 else (
                addr["drop_source" if k != "drop_source" else "fold"])
            for other in alternatives | {alt}:
                test = relocated(linked, {p: other+add-pc-p})
                check(test != elf.va(".text", pc, len(test)), "wrong symbol accepted")
                tested += 1
            edges.append(dict(offset=p, kind=kind, addend=add, role=k, symbol=sym,
                              destination=hex(addr[k]), wrong_copies_rejected=sorted(alternatives)))
        rows, calls = call_rows(s, edges)
        r = dict(start=pc, end=pc+len(linked), size=len(linked), source_offset=len(packed),
                 source_body_sha256=sha(linked), target_body_sha256=sha(elf.va(".text", pc, len(linked))),
                 raw_body_sha256=sha(s.raw), raw_equal=predictions["body"]["raw_equal"],
                 placed_equal=len(linked), unplaced=[], edges=edges, symbol=s.name, lsda_rows=rows,
                 calls=calls, comparisons=predictions, tikv_raw_equal=sum(a == b for a, b in zip(s.other, linked)))
        records[hex(pc)] = r
        packed.extend(linked)
        print(f"{pc:#x} raw {r['raw_equal']}/{len(linked)} tikv {r['tikv_raw_equal']}/{len(linked)} "
              f"placed {len(linked)}/{len(linked)} fields {len(edges)} calls {len(calls)} "
              f"FDE {len(parts['fde'][1])} LSDA {len(s.lsda)} rows {len(rows)}")
    check(len(packed) == 1030 and wrong > 0, "extent and controls")
    print(f"Rejected {tested} wrong targets, including {wrong} alternate helper copies")
    return records, bytes(packed), dict(wrong_bindings=tested, alternate_copies=wrong)


def analyze(selectors, old):
    data = (ROOT / frame.NODE).read_bytes()
    check(sha(data) == SHA, "node #115")
    elf = frame.Elf(data, 3)
    cies, fdes = eh_frame_records(data)
    # Hide the complete measured bodies and unwind records. The parser is
    # consulted for the regions to censor, never to supply their fields.
    public = [r for r in fdes if r["start"] not in SELECTORS]
    anchors = [r if r["start"] not in SELECTORS else {"fde": r["fde"]} for r in fdes]
    check(len(fdes)-len(public) == 2, "held-out FDEs")
    previous = None
    for fill in (0, 0xa5):
        hidden = bytearray(data)
        for r in fdes:
            if r["start"] in SELECTORS:
                s = selectors[r["start"]]
                for sec, a, n in ((".text", r["start"], len(s.raw)), (".gcc_except_table", r["lsda"], len(s.lsda)),
                                  (".eh_frame", r["fde"], i32(elf.va(".eh_frame", r["fde"], 4), 0)+4)):
                    va, off, size = elf.sec[sec]
                    check(va <= a <= a+n <= va+size, "redaction bounds")
                    hidden[off+a-va:off+a-va+n] = bytes([fill]) * n
        blind = frame.Elf(hidden, 3)
        addr, evidence = bindings(blind, public, old)
        plan, outside = predict(blind, selectors, anchors, cies, addr)
        if previous is not None:
            check(previous == (plan, evidence), "holdout sensitivity")
        previous = plan, evidence
        del blind, hidden
    print("Both text bodies, FDEs and LSDAs hidden together with 00 and a5: identical predictions")
    windows, packed, controls = compare(elf, plan, selectors, evidence, addr, fdes)
    routes = ownership(elf, addr, fdes)
    print("Info API: 2 L4 dispatchers, 4 workers, all 12 direct callers accounted for")
    print(f"placed.bin {len(packed)} bytes SHA-256 {sha(packed)}")
    return dict(target_sha256=SHA, placed_sha256=sha(packed), sources={str(f.relative_to(ROOT)): h
                for f, h in INPUT.items()}, bodies=windows, outside_table=outside, witnesses=evidence,
                controls=controls, l4_callers=routes), packed


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--record", action="store_true")
    opts = args.parse_args()
    for f, h in INPUT.items():
        check(sha(f.read_bytes()) == h, f.name)
    print("Linux x86-64 node #115 SHA-256", SHA)
    print(subprocess.check_output([DUMP, "--version"], text=True).splitlines()[0])
    old = json.loads((PAIR / "records.json").read_text(encoding="utf-8"))["builds"]
    linked = bytes.fromhex((PAIR / "rebuilt.hex").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        objs = compile_pair(Path(tmp))
        selectors = {pc: Selector(pc, objs, old, linked) for pc in SELECTORS}
    records, packed = analyze(selectors, old)
    for name, body in (("placed.bin", packed), ("records.json", (json.dumps(records, indent=2) + "\n").encode())):
        path = HERE / name
        if opts.record:
            path.write_bytes(body)
        check(path.read_bytes() == body, "record drift " + name)
    print("PASS", "recorded" if opts.record else "compared", "placed.bin and records.json")


if __name__ == "__main__":
    main()
