"""RE-011 #3922. Node #115 eth_call request poll 0x2d087e0 against the jsonrpsee server harness. MIT.

Default mode checks the committed bodies.bin and records.json against the target ELF: digest,
.eh_frame extent, equality outside relocation fields, the one-to-one relocation symbol and
destination map (also against the RE-011-i3922-jsonrpsee-server-glue records), LSDA call-site
rows, the method literal, the registration and handler tables, and five corruption controls.

--rebuild builds the pinned jsonrpsee-server-glue harness with this packet's harness_lib.rs
(rustc 1.95.0, offline, locked) and requires the committed bytes, fields, symbols, LSDA rows
and the compiled handler-table size and alignment.
It also requires the 19 windows of that glue packet to qualify unchanged in the same build.
--control also builds that harness with its own lib.rs and requires the same-length eth_call
poll to differ outside relocation fields at exactly the offsets recorded under "control".
--write regenerates bodies.bin and records.json from the rebuild (needs --rebuild --control).
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
GLUE = ROOT / "research/work-items/RE-011-i3922-jsonrpsee-server-glue"
# Harness inputs taken unchanged from the glue packet; src/lib.rs only for --control.
GLUE_FILES = {
    "Cargo.toml": "0f5dcbb212f90c188bbf4885378e3cea12e72bc59f6c9e863cb6edd6e27ce15d",
    "Cargo.lock": "dd2f824b66e3fa09c3504c49713c6dcd57c04f821e0d664198b6a3d5a5d8a94f",
    "src/main.rs": "d08fba0ae4da74c9cc4c65fe915ec26599bc2dd8c8703584dd3d2d75192b27cf",
    "src/filler.rs": "78974dcc36e5ba96f0e265b1166ee170875ed19bdb33d4f1097ae342e060b3ae",
    "src/lib.rs": "c7d08b4041fc33c37cb8a0a0b9990c33858ac264d72a58f9ad77e634fed14e3b",
}
LIB = HERE / "harness_lib.rs"
POLL = "jsonrpsee_core6server10rpc_module24RpcModule$LT$Context$GT$21register_async_method"
# FDE start, end, method, method literal, outer future table, boxed handler table.
TARGETS = [(0x2d087e0, 0x2d09986, "eth_call", 0x459618, 0x6450a28, 0x6445868)]
# Table words: drop function, size, alignment, poll function (pointers via RELATIVE relocations).
TABLES = {
    0x6450a28: (0x2dd6bd0, 0x88, 8, 0x2d087e0),
    0x6445868: (0x29ea680, 0x8b0, 0x10, 0x2a2a0e0),
}


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(cond, msg):
    if not cond:
        raise ValueError(msg)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def uleb(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, at


def call_sites(data):
    """Call-site rows (start, length, landing pad, action) of one LSDA."""
    check(data[0] == 255, "LSDA landing pad base")
    at = 1
    if data[at] != 255:
        _, at = uleb(data, at + 1)
    else:
        at += 1
    check(data[at] == 1, "LSDA call-site encoding")
    size, at = uleb(data, at + 1)
    end, rows = at + size, []
    while at < end:
        row = []
        for _ in range(4):
            value, at = uleb(data, at)
            row.append(value)
        rows.append(row)
    return rows


def label_of(elf, symtab, sym, stem):
    label = sym.name or elf.get_section(sym["st_shndx"]).name
    return stem + ":" + label if sym["st_info"]["bind"] == "STB_LOCAL" else label


def extract(deps):
    """Post-LTO app objects: functions name -> [(code, fields, names, lsda rows)] and data symbols."""
    from elftools.elf.elffile import ELFFile
    funcs, data = {}, {}
    for path in sorted(deps.glob("app-*.rcgu.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            stem = path.name.split(".")[-3]
            symtab = elf.get_section_by_name(".symtab")
            for sec in elf.iter_sections():
                if sec.name.startswith(".text.") and sec["sh_size"]:
                    name = sec.name[6:]
                    fields, names = [], []
                    rela = elf.get_section_by_name(".rela" + sec.name)
                    if rela is not None:
                        rsyms = elf.get_section(rela["sh_link"])
                        for r in sorted(rela.iter_relocations(), key=lambda r: r["r_offset"]):
                            fields.append(dict(offset=r["r_offset"], width=4, type=r["r_info_type"],
                                               addend=r["r_addend"]))
                            names.append(label_of(elf, rsyms, rsyms.get_symbol(r["r_info_sym"]), stem))
                    lsda = elf.get_section_by_name(".gcc_except_table." + name)
                    rows = call_sites(lsda.data()) if lsda is not None else []
                    funcs.setdefault(name, []).append((sec.data(), fields, names, rows))
            for sym in symtab.iter_symbols():
                idx = sym["st_shndx"]
                if not isinstance(idx, int) or sym["st_info"]["type"] not in ("STT_OBJECT", "STT_NOTYPE", "STT_SECTION"):
                    continue
                sec = elf.get_section(idx)
                if not sec.name.startswith((".data.rel.ro", ".rodata")):
                    continue
                rela = elf.get_section_by_name(".rela" + sec.name)
                rels = {}
                if rela is not None:
                    rsyms = elf.get_section(rela["sh_link"])
                    rels = {r["r_offset"]: (label_of(elf, rsyms, rsyms.get_symbol(r["r_info_sym"]), stem), r["r_addend"])
                            for r in rela.iter_relocations()}
                data[label_of(elf, symtab, sym, stem)] = (sec.data(), sym["st_value"], rels)
    return funcs, data


def destination(body, start, field):
    return start + field["offset"] - field["addend"] + struct.unpack_from("<i", body, field["offset"])[0]


def target_reader():
    from elftools.elf.elffile import ELFFile
    import io
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == SHA, "target digest")
    secs = [s for s in sections(image) if s["address"]]

    def raw(va, length):
        s = next(s for s in secs if s["address"] <= va and va + length <= s["address"] + s["size"])
        i = va - s["address"] + s["offset"]
        return image[i:i + length]

    elf = ELFFile(io.BytesIO(image))
    relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    return raw, {f["start"]: f for f in eh_frame_records(image, secs)[1]}, relative


def table_words(target, va):
    raw, _, relative = target
    words = struct.unpack("<4Q", raw(va, 32))
    check(words[0] == 0 and words[3] == 0 and va in relative and va + 24 in relative, f"{va:x} pointer slots")
    return (relative[va], words[1], words[2], relative[va + 24])


def glue_map(target):
    """Symbol -> destination over the 19 glue windows, read from their target bodies."""
    raw = target[0]
    doc = json.loads((GLUE / "records.json").read_text())
    out = {}
    for rec in doc["records"]:
        body = raw(rec["start"], rec["length"])
        for field, symbol in zip(rec["relocations"], rec["symbols"], strict=True):
            out[symbol] = destination(body, rec["start"], field)
    return out


def validate(blob, doc, target):
    raw, fdes, _ = target
    check(doc["target_sha256"] == SHA and digest(blob) == doc["bodies_sha256"], "evidence digests")
    check(len(doc["records"]) == len(TARGETS), "record count")
    shared = glue_map(target)
    forward, reverse, total, equal, nfields, agree = {}, {}, 0, 0, 0, 0
    for va, words in TABLES.items():
        check(table_words(target, va) == words, f"{va:x} table words")
    for rec, (start, end, method, literal, outer, handler) in zip(doc["records"], TARGETS, strict=True):
        size = end - start
        check((rec["start"], rec["end"], rec["length"], rec["method"]) == (start, end, size, method), f"{start:x} extent")
        fde = fdes.get(start)
        check(fde is not None and fde["end"] == end and fde.get("lsda"), f"{start:x} FDE")
        check(raw(literal, len(method)) == method.encode(), f"{start:x} method literal")
        check(TABLES[outer][3] == start and TABLES[handler][1:3] == tuple(rec["handler_table"]["size_align"]),
              f"{start:x} tables")
        code = blob[rec["source_offset"]:rec["source_offset"] + rec["length"]]
        body = raw(start, size)
        check(len(code) == size, f"{start:x} source length")
        check(digest(code) == rec["source_body_sha256"] and digest(body) == rec["target_body_sha256"],
              f"{start:x} body digests")
        fields = rec["relocations"]
        stats = compare(code, body, fields)
        check(stats["relocation_qualified"] and not stats["non_relocation_difference_offsets"],
              f"{start:x} differs outside relocation fields")
        check(not compare(code, body, [])["relocation_qualified"], f"{start:x} unmasked negative")
        for field in fields:
            check(field["type"] in (2, 4, 9, 41, 42) and code[field["offset"]:field["offset"] + 4] == bytes(4),
                  f"{start:x} field")
        check(len(rec["symbols"]) == len(fields), f"{start:x} symbol count")
        dests = []
        for field, symbol in zip(fields, rec["symbols"], strict=True):
            dest = destination(body, start, field)
            dests.append(dest)
            check(forward.setdefault(symbol, dest) == dest, f"{symbol} maps to two destinations")
            check(reverse.setdefault(dest, symbol) == symbol, f"{dest:x} maps to two symbols")
            if symbol in shared:
                check(shared[symbol] == dest, f"{symbol} disagrees with the glue packet")
                agree += 1
        check([f"{d:#x}" for d in dests] == rec["destinations"], f"{start:x} recorded destinations")
        check(handler in dests and outer not in dests, f"{start:x} handler table reference")
        check(rec["call_sites"] == call_sites(raw(fde["lsda"], 4096)), f"{start:x} LSDA call sites")
        total += size
        equal += stats["raw_equal_bytes"]
        nfields += len(fields)
    return dict(windows=len(TARGETS), bytes=total, raw_equal_bytes=equal, relocations=nfields,
                symbols=len(forward), destinations=len(reverse), shared_with_glue=agree)


def negative_controls(blob, doc, target):
    rejected = []
    rec = doc["records"][0]
    for name in ("byte_flip_non_reloc", "truncated_body", "missing_relocation", "swapped_symbol", "lsda_row"):
        b, d = bytearray(blob), copy.deepcopy(doc)
        r = d["records"][0]
        if name == "byte_flip_non_reloc":
            masked = {f["offset"] + i for f in rec["relocations"] for i in range(4)}
            at = next(i for i in range(rec["length"]) if i not in masked)
            b[rec["source_offset"] + at] ^= 1
            r["source_body_sha256"] = digest(bytes(b[rec["source_offset"]:rec["source_offset"] + rec["length"]]))
        elif name == "truncated_body":
            r["length"] -= 1
        elif name == "missing_relocation":
            r["relocations"].pop(0)
            r["symbols"].pop(0)
            r["destinations"].pop(0)
        elif name == "swapped_symbol":
            r["symbols"][0] = next(s for s in r["symbols"] if s != r["symbols"][0])
        elif name == "lsda_row":
            r["call_sites"] = r["call_sites"][1:]
        d["bodies_sha256"] = digest(bytes(b))
        try:
            validate(bytes(b), d, target)
        except ValueError:
            rejected.append(name)
            continue
        raise AssertionError("control accepted: " + name)
    return rejected


def build(lib_text, target_dir):
    """Copy the pinned glue harness, substitute src/lib.rs and build it; return extract()."""
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        crate = Path(tmp) / "harness"
        for rel, want in GLUE_FILES.items():
            src = GLUE / "harness" / rel
            check(digest(src.read_bytes()) == want, f"glue harness input {rel} changed")
            (crate / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, crate / rel)
        (crate / "src/lib.rs").write_text(lib_text)
        env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), RUSTFLAGS="-C save-temps")
        cmd = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "--target", TRIPLE]
        subprocess.run(cmd, cwd=crate, env=env, check=True)
        return extract(Path(target_dir) / TRIPLE / "release" / "deps")


def polls(funcs, length):
    return [(n, c) for n, cs in sorted(funcs.items()) for c in cs if POLL in n and len(c[0]) == length]


def compiled_table(data, symbol, addend):
    """Size and alignment words of the rebuilt handler vtable (PC-relative reference), and its poll symbol."""
    blob, value, rels = data[symbol]
    at = value + addend + 4
    words = struct.unpack_from("<4Q", blob, at)
    return [words[1], words[2]], rels.get(at + 24, (None,))[0]


def write(funcs, data, target):
    raw = target[0]
    records, blob = [], b""
    for start, end, method, literal, outer, handler in TARGETS:
        body = raw(start, end - start)
        found = [(n, c) for n, c in polls(funcs, end - start) if compare(c[0], body, c[1])["relocation_qualified"]]
        check(len(found) == 1, f"{start:x}: {len(found)} qualifying rebuilt polls")
        name, (code, fields, names, rows) = found[0]
        dests = [destination(body, start, f) for f in fields]
        at = dests.index(handler)
        table_symbol, table_addend = names[at], fields[at]["addend"]
        size_align, poll = compiled_table(data, table_symbol, table_addend)
        stats = compare(code, body, fields)
        records.append(dict(method=method, start=start, end=end, length=len(code), source_offset=len(blob),
                            symbol=name, source_body_sha256=digest(code), target_body_sha256=digest(body),
                            raw_equal_bytes=stats["raw_equal_bytes"],
                            raw_difference_offsets=stats["raw_difference_offsets"],
                            relocations=fields, symbols=names, destinations=[f"{d:#x}" for d in dests],
                            call_sites=rows,
                            handler_table=dict(va=f"{handler:#x}", symbol=table_symbol, addend=table_addend,
                                               size_align=size_align, poll_symbol=poll)))
        blob += code
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target="node115", target_sha256=SHA,
               compiler="rustc 1.95.0 (59807616e), opt-level 3, ThinLTO, overflow checks, 18 codegen units, save-temps",
               harness=dict(glue_files=GLUE_FILES, lib_rs_sha256=digest(LIB.read_bytes())),
               bodies_sha256=digest(blob), records=records)
    return blob, doc


def glue_windows(funcs, target):
    """The 19 jsonrpsee-server-glue windows must still qualify in this build, byte for byte."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("glue_verify", GLUE / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    blob, doc = mod.write(funcs, target[:2])
    check(blob == (GLUE / "bodies.bin").read_bytes(), "glue windows differ in this build")
    return len(doc["records"])


def control_record(funcs, target):
    raw = target[0]
    out = []
    for start, end, method, *_ in TARGETS:
        body = raw(start, end - start)
        cands = polls(funcs, end - start)
        rows = []
        for name, (code, fields, names, _) in cands:
            st = compare(code, body, fields)
            rows.append(dict(symbol=name, relocation_qualified=st["relocation_qualified"],
                             non_relocation_difference_offsets=st["non_relocation_difference_offsets"]))
        out.append(dict(method=method, start=start, same_length_polls=rows))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--control", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--target-dir")
    args = ap.parse_args()
    target = target_reader()
    check(not args.write or (args.rebuild and args.control), "--write needs --rebuild --control")
    (ROOT / "work").mkdir(exist_ok=True)
    built = control = None
    if args.rebuild:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
            built = build(LIB.read_text(), Path(args.target_dir or td) / "packet")
    if args.control:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
            funcs, _ = build((GLUE / "harness/src/lib.rs").read_text(), Path(args.target_dir or td) / "control")
            control = control_record(funcs, target)
    if args.write:
        blob, doc = write(*built, target)
        doc["control"] = control
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        print(f"WROTE {len(doc['records'])} records, {len(blob)} B")
    blob = (HERE / "bodies.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_222_0134)
    check(doc["harness"]["lib_rs_sha256"] == digest(LIB.read_bytes()) and doc["harness"]["glue_files"] == GLUE_FILES,
          "harness inputs")
    if built is not None:
        funcs, data = built
        for rec in doc["records"]:
            got = [c for n, c in polls(funcs, rec["length"]) if n == rec["symbol"]]
            src = blob[rec["source_offset"]:rec["source_offset"] + rec["length"]]
            check(got == [(src, rec["relocations"], rec["symbols"], rec["call_sites"])],
                  f"rebuilt {rec['start']:x} differs from committed evidence")
            ht = rec["handler_table"]
            check(compiled_table(data, ht["symbol"], ht["addend"]) ==
                  (ht["size_align"], ht["poll_symbol"]), "compiled handler table")
        print("PASS (REBUILD): rebuilt poll equals the committed body, fields, symbols, LSDA rows and handler table")
        print(f"PASS (GLUE): the {glue_windows(funcs, target)} RE-011-i3922-jsonrpsee-server-glue windows still "
              "qualify in this build with byte-identical bodies")
    if control is not None:
        check(control == doc["control"], "control build differs from the recorded control")
        for c in control:
            check(len(c["same_length_polls"]) == 1 and not c["same_length_polls"][0]["relocation_qualified"],
                  "control poll qualifies")
            print(f"PASS (CONTROL): glue lib.rs gives a same-length {c['method']} poll with "
                  f"{len(c['same_length_polls'][0]['non_relocation_difference_offsets'])} bytes differing "
                  "outside relocation fields")
    s = validate(blob, doc, target)
    print(f"PASS: {s['windows']}/{s['windows']} windows relocation-qualified, {s['bytes']} B, "
          f"{s['raw_equal_bytes']} B raw-equal, {s['relocations']} relocation fields, "
          f"{s['symbols']} symbols to {s['destinations']} destinations one-to-one, "
          f"{s['shared_with_glue']} fields agree with the glue packet's symbols, LSDA call sites equal, "
          "registration and handler tables checked, 0 non-reloc diffs")
    if args.self_test:
        ctrls = negative_controls(blob, doc, target)
        print(f"PASS (SELF-TEST): {len(ctrls)}/5 negative controls rejected: {', '.join(ctrls)}")


if __name__ == "__main__":
    main()
