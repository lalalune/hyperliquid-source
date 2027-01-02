"""Link and lay out all 57 FDEs in the #115 ThinLTO URL run."""
import argparse
from hashlib import sha256
import io
from itertools import product
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-002-node115-url-source-link"
SCRIPT = "3a94da4648c36d9f1947be0a6bbfb1bedb72ada2d4eda597380ae8cd451a9b3d"
if sha256((PRIOR / "rebuild.py").read_bytes()).hexdigest() != SCRIPT:
    raise ValueError("changed linker")
url = SimpleNamespace(**runpy.run_path(str(PRIOR / "rebuild.py")))
db, uw, require, digest = url.db, url.uw, url.require, url.digest
URL_TABLE = "03d28c7bd4283bbf7e45dd67cebe65bc2d25c17bc9ca34875d2659318e88b9ac"
REGISTRY = "99a47685b07694c26605d35367d4e7ef5495640473017fa9c104c0860a39cbf2"
START, END = 0x5d01f00, 0x5d0de50

# Ordered live source sections of each codegen unit, decoded independently of any node operands.
LIVE = {
    "url-0": [7, 10, 13, 20, 30],
    "url-1": [3, 5, 7, 9, 13, 15, 18, 23, 28, 31, 33, 36, 38, 41, 43, 48, 52, 55, 57, 59,
              61, 64, 67, 68, 70, 74, 77, 81],
    "url-2": [3, 5, 7, 9, 14, 17, 19],
    "url-3": [3, 5, 7, 9, 11, 13, 16, 18],
    "url-4": [6, 8, 14, 16, 20],
    "url-5": [3, 11],
    "url-7": [9, 11],
}


def positions(env):
    sections = {}
    cursor = START
    for unit, indices in LIVE.items():
        o = env.objects[unit]
        for i in indices:
            align = o.sec[i][8]
            require(o.names[i].startswith(".text.") and align in (1, 16), "section alignment")
            cursor = (cursor+align-1) & -align
            require(env.frames[cursor]["end"] == cursor+len(o.data(i)), "FDE length")
            require(env.placed.setdefault((unit, i), cursor) == cursor, "previous URL addresses")
            sections[cursor] = (unit, i)
            cursor += len(o.data(i))
    require((cursor+15) & -16 == END and END in env.frames, "UTF-8 boundary")
    require(set(sections) == {va for va in env.frames if START <= va < END} and len(sections) == 57, "all FDEs")
    return sections


def relro(env):
    keys = []
    for unit in list(LIVE)[:6]:
        o = env.objects[unit]
        keys.extend((unit, i) for i, s in enumerate(o.names)
                    if s.startswith(".data.rel.ro.") and (unit != "url-5" or i == 18))
    payload = b"".join(env.objects[u].data(i) for u, i in keys)
    require(env.relro.count(payload) == 1, "unique data section chain")
    cursor = start = env.rbase+env.relro.index(payload)
    pointers, locations = [], []
    env.table = {}
    for unit, i in keys:
        o = env.objects[unit]
        env.table[unit, i] = cursor
        if len(o.data(i)) == 24:
            require(cursor in uw.addresses(env, o, i, 0), "source location")
            locations.append([unit, i, cursor, env.relative[cursor], *struct.unpack_from("<QII", o.data(i), 8)])
        else:
            for pos, kind, (sym, _, j, v), add in o.relocations(i):
                u, index, value = url.resolve(env, unit, sym, j, v)
                dest = env.placed[u, index]
                require(kind == 1 and value == add == 0 and env.relative[cursor+pos] == dest, "source vtable")
                pointers.append([unit, i, pos, dest, u, index])
        cursor += len(o.data(i))
    env.report["relro"] = dict(start=start, end=cursor, sha256=digest(payload),
                               locations=locations, vtable_pointers=pointers)


def rodata(env):
    env.literals = {}
    env.report.update(groups=[], icu=[], switches=[], merged={})
    groups = {
        "url-0": [32, 40, 47, *range(50, 57), 58],
        "url-1": [86, 87, 88, 89, 95, 97, 157, 170, 180, 186, 201, *range(222, 233)],
        "url-2": [26, 29, 73, 74],
        "url-3": [24, 25, 26, 27],
    }
    for unit, obj in env.objects.items():
        if unit.startswith("percent_encoding-"):
            for i, s in enumerate(obj.names):
                if s.startswith(".rodata.") and obj.data(i).startswith(b"%00%01%02"):
                    require(len(obj.data(i)) == 768 and obj.data(i+1) == b"mid > len", "percent table")
                    groups[unit] = [i, i+1]
    require(len(groups) == 5, "literal groups")
    for unit, ids in groups.items():
        o = env.objects[unit]
        values = b"".join(o.data(i) for i in ids)
        require(env.ro.count(values) == 1, "ordered literal group")
        cursor = start = env.ro.index(values)+env.rb
        for i in ids:
            env.literals[unit, i] = cursor
            cursor += len(o.data(i))
        env.report["groups"].append(dict(unit=unit, start=start, end=cursor, sections=ids, sha256=digest(values)))
    # The Debug table is right after the live non-merge strings. Two of its
    # labels moved into mergeable pools, so compare every full table candidate.
    o = env.objects["url-0"]
    sizes = o.data(64)
    begin = (env.report["groups"][0]["end"]+7) & -8
    require(env.ro[begin-env.rb:begin-env.rb+len(sizes)] == sizes and len(sizes) == 80, "Debug lengths")
    env.literals["url-0", 64] = begin
    place = env.literals["url-0", 65] = begin+len(sizes)
    cells = []
    for pos, kind, (_, _, index, v), add in o.relocations(65):
        value = o.data(index)
        require(kind == 2 and add == pos and v == 0 and len(value) == struct.unpack_from("<Q", sizes, 2*pos)[0],
                "variant lengths and offsets")
        if ("url-0", index) in env.literals:
            choices = [env.literals["url-0", index]]
        else:
            require(o.sec[index][2] & 16 and o.sec[index][9] == len(value), "merged word")
            choices = occurrences(env, value)
        cells.append([(pos, dest, add) for dest in choices])
    require(len(cells) == 10, "all parse errors")
    fields, = [f for f in product(*cells) if db.prior.apply_pc32(o.data(65), place, f) ==
               env.ro[place-env.rb:place-env.rb+len(o.data(65))]]
    env.report["debug_table"] = dict(start=begin, table=place, sizes_sha256=digest(sizes),
                                     choices=[len(x) for x in cells], fields=fields)
    previous = json.loads(db.checked(PRIOR / "linked-comparison.json", URL_TABLE))
    env.report["cst4_anchors"] = previous["cst4_anchors"]
    for word, pos in env.report["cst4_anchors"].items():
        raw = bytes.fromhex(word)
        require(env.ro.count(raw) == 1 and pos == env.rb+env.ro.index(raw), "demangler witness")
    o = env.objects["url-1"]
    data = o.data(o.names.index(".rodata.cst16"))
    env.cst16 = {data[i:i+16]: env.rb+env.ro.index(data[i:i+16])
                 for i in range(0, len(data), 16) if env.ro.count(data[i:i+16]) == 1}


def occurrences(env, needle):
    hits, pos = [], -1
    while (pos := env.ro.find(needle, pos+1)) >= 0:
        hits.append(env.rb+pos)
    return hits


def core_digits(env, core):
    names = ("_RNvXsW_NtNtCsgEmfK2I1SDS_4core3fmt3nummNtB7_5Debug3fmt",
             "_RNvXsZ_NtNtCsgEmfK2I1SDS_4core3fmt3numjNtB7_5Debug3fmt")
    uses, verified = [], {}
    for name in names:
        i, = [x for s, _, x, _ in core.syms if s == name]
        va, = url.candidates(env, core, i)
        require(not START <= va < END, "independent formatter")
        words, options = {}, []
        for pos, kind, (sym, _, j, v), add in core.relocations(i):
            if kind == 9:
                hits = [env.got[sym]]
            else:
                require(kind == 2 and core.names[j].startswith(".rodata."), "formatter field")
                width = core.sec[j][9]
                value = words[pos] = core.data(j)[v:v+width] if width else core.data(j)[v:]
                hits = occurrences(env, value)
            options.append([(pos, dest, add) for dest in hits])
        # Complete linked instruction bodies are compared only after each source-backed binding.
        matches = [fields for fields in product(*options)
                   if db.prior.apply_pc32(core.data(i), va, fields) == env.text[va-env.base:env.frames[va]["end"]-env.base]]
        fields, = matches
        placements = {words[pos]: dest for pos, dest, _ in fields if pos in words}
        require(len(placements) == 4 and (not verified or placements == verified), "two disjoint formatter witnesses")
        verified = placements
        uses.append(dict(function=name, va=va, source_sha256=digest(core.data(i)), fields=fields,
                         options=[len(option) for option in options]))
    env.report["formatters"] = uses
    return verified


def helpers(env, target):
    url.setup_helpers(env)
    directory = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    lib = uw.source_object(directory / "libcore-120cbae4e86ec454.rlib")[1]
    std = json.loads(db.checked(HERE.parent / "RE-002-node115-std-census/census.json", uw.z.CENSUS))["records"]
    for r in std:
        if r["symbol"].endswith(("12pad_integral", "19assert_failed_inner", "16slice_index_fail", "14memchr_aligned")):
            va = r["start"]
            require(digest(env.text[va-env.base:r["end"]-env.base]) == r["target_body_sha256"], "sysroot witness")
            env.got[r["symbol"]], = env.slots[va]
            env.report["helpers"][r["symbol"]] = [va, env.got[r["symbol"]]]
    env.got[uw.DISPLAY] = env.report["display"]["display_slot"]
    jem = json.loads(db.checked(HERE.parent / "RE-002-node115-jemalloc-source-link/linked-comparison.json", url.JEM))
    for row in jem["records"]:
        sym = row["builds"][0]["symbol"]
        if sym in ("_rjem_rallocx", "_rjem_realloc", "_rjem_mallocx"):
            va = row["start"]
            require(digest(env.text[va-env.base:row["end"]-env.base]) == row["sha256"], "jemalloc witness")
            env.got[sym], = env.slots[va]
            env.report["helpers"][sym] = [va, env.got[sym]]
    witnesses = core_digits(env, lib)
    source, = sorted((target / "x86_64-unknown-linux-gnu/release/deps").glob("url_link-*.core-*.rcgu.o.rcgu.o"))
    o = env.objects["core"] = db.Object(source.read_bytes())
    for sym, _, i, v in o.syms:
        if sym.startswith("anon.") and i and o.names[i].startswith(".rodata."):
            width = o.sec[i][9]
            raw = o.data(i)[v:v+width] if width else o.data(i)[v:]
            if raw in witnesses:
                env.got[sym] = witnesses[raw]


def link(env, unit, i, va):
    o, fields, details = env.objects[unit], [], []
    raw = o.data(i)
    for pos, kind, (sym, _, j, val), add in o.relocations(i):
        if sym in env.got and (kind == 9 or kind == 2 and not j and sym.startswith("anon.")):
            dest = env.got[sym]
        elif kind == 4 and sym == "_Unwind_Resume":
            dest = env.unwind
        else:
            u, k, v = url.resolve(env, unit, sym, j, val)
            if env.objects[u].names[k].startswith(".text."):
                require(kind in (2, 4, 9) and not v, "code reference")
                dest = url.helper(env, u, k)
                if kind == 9:
                    dest, = env.slots[dest]
            else:
                require(kind == 2, "source data reference")
                dest = url.data_address(env, unit, i, va, u, k, v)
        fields.append((pos, dest, add))
        details.append([pos, kind, url.symbol(sym or o.names[j]), dest, add])
    code = db.prior.apply_pc32(raw, va, fields)
    end = env.frames[va]["end"]
    expected = env.text[va-env.base:end-env.base]
    require(code == expected, f"raw mismatch at {va:#x}")
    if fields:
        off, dest, add = fields[0]
        other = db.prior.apply_pc32(raw, va, [(off, dest+1, add), *fields[1:]])
    else:
        off = 0
        other = bytes([code[0] ^ 1])+code[1:]
    require(other != expected, "corrupted control")
    build = dict(unit=unit, section_index=i, symbol=url.symbol(o.names[i][6:].removeprefix("unlikely.")),
                 alignment=o.sec[i][8], fields=details, control_offset=off, control_sha256=digest(other))
    return code, dict(start=va, end=end, fde=env.frames[va]["fde"], sha256=digest(code), unlinked_sha256=digest(raw),
                      before_raw_equal_bytes=sum(a == b for a, b in zip(raw, expected)), builds=[build])


def align(tmp, rows, image):
    lines = [".globl _start\n_start:\n"]
    for n, r in enumerate(rows):
        align = r["builds"][0]["alignment"]
        lines.append(f'.section .text.s{n},"ax",@progbits\n.balign {align}\n'
                     f'.incbin "code.bin",{r["image_offset"]},{r["end"]-r["start"]}\n')
    lines.append('.section .text.last,"ax",@progbits\n.balign 16\n.byte 0\n')
    (tmp / "code.bin").write_bytes(image)
    subprocess.run(["as", "--64", "-no-pad-sections", "-o", "code.o"], input="".join(lines),
                   cwd=tmp, text=True, check=True)
    root = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip())
    linker = root / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    subprocess.run([linker, "-flavor", "gnu", "--section-start=.text="+hex(START), "code.o", "-o", "layout"],
                   check=True, cwd=tmp)
    return ELFFile(io.BytesIO((tmp / "layout").read_bytes())).get_section_by_name(".text").data()[:-1]


def rebuild(target, registry, tmp):
    db.checked(HERE / "probe/Cargo.lock", url.LOCK)
    env = url.load(target)
    sections = positions(env)
    relro(env)
    rodata(env)
    helpers(env, target)
    old = [r for r in json.loads(db.checked(registry, REGISTRY))["windows"]
           if r["target"] == "node115" and START < r["end"] and r["start"] < END]
    indexed = {r["start"]: r for r in old}
    require(len(indexed) == len(old) == 42 and set(indexed) <= set(sections), "registry intervals")
    image, upgraded, records, previous = bytearray(), bytearray(), [], []
    for va, (unit, i) in sections.items():
        code, row = link(env, unit, i, va)
        row["image_offset"] = len(image)
        image.extend(code)
        if va in indexed:
            prior = indexed[va]
            require(prior["end"] == row["end"] and prior["target_body_sha256"] == row["sha256"], "whole registered FDE")
            row["id"] = prior["id"]
            row["prior_dependency"] = prior["dependency"]
            if va in env.rows or prior["source"]["body_sha256"] == row["sha256"]:
                previous.append(row)
                continue
            require(prior["source"]["body_sha256"] == row["unlinked_sha256"], "prior source template")
            row["status"] = "upgrade"
        else:
            row["id"] = f"node115-url-text-{va:x}"
            row["status"] = "new"
        row["component"] = "foundation"
        name = row["builds"][0]["symbol"]
        if ("url.." in name and "drop_in_place" not in name) or name.startswith("_ZN3url"):
            row["dependency"] = "vendored-crates"
        elif "5alloc" in name or "_$LT$alloc.." in name:
            row["dependency"] = "rust-alloc"
        else:
            row["dependency"] = "rust-core"
        row["offset"] = len(upgraded)
        upgraded.extend(code)
        records.append(row)
    require(len(records) == 23 and sum(r["status"] == "new" for r in records) == 15, "credit boundary")
    ordered = sorted(records+previous, key=lambda row: row["start"])
    full = align(tmp, ordered, image)
    require(len(full) == END-START and full == env.text[START-env.base:END-env.base], "whole contiguous text")
    layout = dict(start=START, end=END, fdes=len(ordered), code_bytes=len(image), code_sha256=digest(image),
                  padding=len(full)-len(image), bytes=len(full), sha256=digest(full))
    # Prior placements are alternate sources for existing IDs. Reserve the
    # start/end interval claim for newly discovered functions.
    for row in records:
        if row["status"] == "upgrade":
            row["length"] = row.pop("end") - row["start"]
    result = dict(target_sha256=db.prior.TARGET, lock_sha256=url.LOCK, registry_sha256=REGISTRY,
                  prior_linker_sha256=SCRIPT, prior_comparison_sha256=URL_TABLE,
                  source_placement_fields=["offset", "ELF relocation type", "symbol or section", "destination VA", "addend"],
                  code_bytes=len(upgraded), code_sha256=digest(upgraded), text_layout=layout,
                  **env.report, records=records, previously_covered=previous)
    return {"linked-code.bin": upgraded, "linked-text.bin": full,
            "linked-comparison.json": (json.dumps(result, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args.target_dir, args.registry, Path(tmp))
    for path, content in outputs.items():
        if args.output_dir:
            (args.output_dir / path).write_bytes(content)
        else:
            require((HERE / path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
