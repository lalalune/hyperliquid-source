"""Resolve the URL probe against independent Linux #115 ELF anchors, then compare complete FDEs."""
import argparse
from collections import defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
LINK = PACKET.parent / "RE-002-node115-utf8-want-link/rebuild.py"
if sha256(LINK.read_bytes()).hexdigest() != "352988b099afdc3d3dc19e66dc7ba58f66a030ea6ad034e81f0784f5545640bc":
    raise ValueError("linker changed")
uw = SimpleNamespace(**runpy.run_path(str(LINK)))
db, digest, require = uw.db, uw.digest, uw.require

LOCK = "cb2e26304828c0b73aba301b642477ac64251851caa74499d3cbe00e4776c9b1"
W19 = "7bb3741f20893fb2f4dc5dd2025b7500ea9dc074b6aa0e2c0914d4be164a1cdc"
JEM = "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0"
CENSUSES = {
    "vendor": ("cf08908c4648115c71f5e323737047eb7ee0f0e5dc1a80ba7e33d9ec88c66f94", "vendor", list(range(210, 220))),
    "thinlto-std-vendor": ("422963cb59ad7cf883aaa834cf1ba20e9ee13719cc46ad61abbf4e92c8bd05c5", "thinlto", list(range(713, 729))),
    "vendor-overflow": (uw.z.INPUTS["vendor-overflow-census"][0], "ovf-vendor", [234]),
    "rust-tls-runtime": (uw.z.INPUTS["rust-tls-runtime-census"][0], "rust-tls-rt-vendored-crates", [297]),
    "thinlto-wave2": ("0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc", "w2-thinlto", [864]),
}


def symbol(name):
    # Only the printed descriptor omits Cargo disambiguators. All lookups use full in-build symbols.
    name = re.sub(r"17h[0-9a-f]{16}E(?=\.|$)", "", name)
    name = re.sub(r"\.llvm\.\d+$", "", name)
    return re.sub(r"\.([0-9a-f]{32})\.", ".", name)


def load(target):
    db.checked(PACKET / "probe/Cargo.lock", LOCK)
    env = SimpleNamespace(objects={}, definitions={}, rows={}, placed={}, report={})
    for f in sorted((target / "x86_64-unknown-linux-gnu/release/deps").glob("url_link-*.rcgu.o.rcgu.o")):
        crate = f.name.split(".")[1].split("-")[0]
        if crate not in ("url", "icu_collections", "idna", "percent_encoding", "rustc_demangle"):
            continue
        key = crate + "-" + f.name.split("-cgu.")[-1].split(".")[0]
        require(key not in env.objects, "mixed builds")
        o = env.objects[key] = db.Object(f.read_bytes())
        for name, _, i, v in o.syms:
            if i and i < len(o.names) and name:
                env.definitions[name] = (key, i, v)
    source = {}
    for unit, o in env.objects.items():
        if unit.startswith("url-"):
            for i, name in enumerate(o.names):
                if name.startswith(".text.") and "url" in name:
                    source[digest(o.data(i))] = (unit, i)
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    env.frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    elf = env.elf = ELFFile(io.BytesIO(node))
    for section, region, base in ((".text", "text", "base"), (".rodata", "ro", "rb"), (".data.rel.ro", "relro", "rbase")):
        s = elf.get_section_by_name(section)
        setattr(env, region, s.data())
        setattr(env, base, s["sh_addr"])
    env.lo, env.hi = db.bounds(elf, ".got")
    env.got, env.relative, env.slots = {}, {}, defaultdict(list)
    dyn = elf.get_section_by_name(".dynsym")
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        pos = r["r_offset"]
        if r["r_info_type"] == 8:
            env.relative[pos] = r["r_addend"]
            if env.lo <= pos < env.hi:
                env.slots[r["r_addend"]].append(pos)
        elif r["r_info_type"] == 6:
            name = dyn.get_symbol(r["r_info_sym"]).name
            require(name not in env.got, "ambiguous import")
            env.got[name] = pos
    jumps = [dyn.get_symbol(r["r_info_sym"]).name for r in elf.get_section_by_name(".rela.plt").iter_relocations()]
    env.unwind = db.bounds(elf, ".plt")[0] + 16*(1+jumps.index("_Unwind_Resume"))
    for name, (checksum, prefix, indices) in CENSUSES.items():
        path = PACKET.parent / ("RE-002-node115-"+name+"-census/census.json")
        rows = json.loads(db.checked(path, checksum))["records"]
        for n in indices:
            r = rows[n]
            va = r["start"]
            unit, i = source[r["source_body_sha256"]]
            require(r["crate"] == "url" and r["end"] == env.frames[va]["end"] and
                    r["end"] - va == len(env.objects[unit].data(i)), "source and FDE extent")
            env.rows[va] = (f"node115-{prefix}-{va:x}", r, unit, i)
            env.placed[unit, i] = va
    require(len(env.rows) == 29 and sum(r["raw_equal"] for _, r, _, _ in env.rows.values()) == 2, "two prior raw matches")
    return env


def candidates(env, o, i, scope=None):
    raw = o.data(i)
    rels = [pos for pos, typ, _, _ in o.relocations(i) if typ in (2, 4, 9)]
    require(len(rels) == len(list(o.relocations(i))), "unknown helper relocation")
    chunks = list(zip([0]+[p+4 for p in rels], rels+[len(raw)]))
    return [a for a in (scope if scope is not None else env.frames)
            if a in env.frames and env.frames[a]["end"] == a+len(raw)
            and all(raw[x:y] == env.text[a-env.base+x:a-env.base+y] for x, y in chunks)]


def resolve(env, unit, sym, j, value):
    if not j:
        return env.definitions[sym]
    return unit, j, value


def helper(env, unit, i):
    if (unit, i) in env.placed:
        return env.placed[unit, i]
    o = env.objects[unit]
    name = o.names[i]
    scope = None
    if unit.startswith("url-"):
        scope = [a for a in env.frames if min(env.rows) <= a < 0x5d0de50]
    choices = candidates(env, o, i, scope)
    witness = {}
    if unit.startswith("icu_collections-") and "8grow_one" in name:
        # The short repeated allocator helper is bracketed by two complete same-unit functions.
        left = max(k for k in range(i) if o.names[k].startswith(".text."))
        right = min(k for k in range(i+1, len(o.names)) if o.names[k].startswith(".text."))
        require("Char16TrieIterator6next16" in o.names[left] and "finish_grow" in o.names[right], "ICU order")
        before = candidates(env, o, left)
        after = candidates(env, o, right)
        witness = dict(before=before, after=after, candidates=choices)
        choices = [a for a in choices if any((env.frames[x]["end"]+15) & ~15 == a for x in before)
                   and (env.frames[a]["end"]+15) & ~15 in after]
    va, = choices
    env.placed[unit, i] = va
    env.report["helper_shapes"].append(dict(unit=unit, section=i, name=symbol(name), start=va,
                                             sha256=digest(o.data(i)), **witness))
    return va


def setup_helpers(env):
    env.report["helper_shapes"] = []
    direct = {}
    required = set()
    for _, _, unit, i in env.rows.values():
        required.update(name for _, k, (name, _, _, _), _ in env.objects[unit].relocations(i) if k == 9)
    std = json.loads(db.checked(PACKET.parent / "RE-002-node115-std-census/census.json", uw.z.CENSUS))["records"]
    for r in std:
        if r["symbol"] in required:
            va = r["start"]
            require(digest(env.text[va-env.base:r["end"]-env.base]) == r["target_body_sha256"], "std target")
            direct[r["symbol"]] = va
    r = json.loads(db.checked(PACKET.parent / "RE-002-node115-unmined-crates-wave19-census/census.json", W19))["windows"][15]
    require(r["crate"] == "idna" and digest(env.text[r["start"]-env.base:r["end"]-env.base]) == r["target_body_sha256"],
            "Uts46 helper")
    key, = [name for name in required if symbol(name) == symbol(r["source_symbol"])]
    direct[key] = r["start"]
    jem = json.loads(db.checked(PACKET.parent / "RE-002-node115-jemalloc-source-link/linked-comparison.json", JEM))
    for r in jem["records"]:
        name = r["builds"][0]["symbol"]
        if name in required:
            require(digest(env.text[r["start"]-env.base:r["end"]-env.base]) == r["sha256"], "jemalloc helper")
            direct[name] = r["start"]
    directory = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    core = uw.source_object(directory / "libcore-120cbae4e86ec454.rlib")[1]
    alloc = uw.source_object(directory / "liballoc-6e6df4ffe0af4d15.rlib")[1]
    panic = {name for name, _, i, _ in core.syms if i and "11panic_const" in name and
             any(name.endswith("_"+p+"_overflow") for p in ("add", "sub", "mul", "neg", "shl", "shr"))}
    slots, env.report["overflow"] = uw.z.panic_slots(env.elf, panic, env.relative, env.frames,
                                                      env.text, env.base, env.ro, env.rb)
    env.got.update(slots)
    for name, _, i, _ in core.syms:
        if i and name in required and name.endswith(("16slice_error_fail", "8LowerHex3fmt")):
            direct[name], = candidates(env, core, i, env.slots)
    specials, env.report["display"] = uw.helpers(env)
    name, i = next((s, j) for s, _, j, _ in alloc.syms if j and s.endswith("9split_off13assert_failed"))
    fields = []
    for offset, typ, (sym, _, j, v), add in alloc.relocations(i):
        if typ == 2:
            dest, = uw.addresses(env, alloc, j, v)
        else:
            require(typ == 9, "split_off GOT")
            dest = specials[sym]
        fields.append((offset, dest, add))
    opts = candidates(env, alloc, i, env.slots)
    va, = [a for a in opts if db.prior.apply_pc32(alloc.data(i), a, fields) ==
           env.text[a-env.base:env.frames[a]["end"]-env.base]]
    direct[name] = va
    env.report["split_off"] = dict(va=va, alternatives=opts, fields=fields)
    for name, va in direct.items():
        env.got[name], = env.slots[va]
    env.report["helpers"] = {symbol(name): [start, env.got[name]] for name, start in sorted(direct.items())}


def setup_relro(env):
    # All RELRO sections in the first three URL units survive, including the string vtables.
    sections = []
    for unit in ("url-0", "url-1", "url-2"):
        o = env.objects[unit]
        sections.extend((unit, i) for i, s in enumerate(o.names) if s.startswith(".data.rel.ro."))
    raw = b"".join(env.objects[u].data(i) for u, i in sections)
    require(env.relro.count(raw) == 1, "entire URL RELRO layout")
    start = cursor = env.rbase + env.relro.index(raw)
    table, entries, calls = {}, [], []
    for unit, i in sections:
        table[unit, i] = cursor
        o = env.objects[unit]
        if len(o.data(i)) == 24:
            require(cursor in uw.addresses(env, o, i, 0), "source location")
            _, size, line, col = struct.unpack("<QQII", o.data(i))
            entries.append([unit, i, cursor, env.relative[cursor], size, line, col])
        else:
            for pos, typ, (name, _, j, value), add in o.relocations(i):
                require(typ == 1 and value == add == 0, "absolute vtable pointer")
                u, j, v = resolve(env, unit, name, j, value)
                target = env.relative[cursor+pos]
                require(v == 0 and target in candidates(env, env.objects[u], j, [target]), "vtable source function")
                calls.append([unit, i, pos, target, u, j, symbol(env.objects[u].names[j])])
        cursor += len(o.data(i))
    env.report["relro"] = dict(start=start, end=cursor, sha256=digest(raw), locations=entries, functions=calls)
    env.table = table


def setup_literals(env):
    env.literals = {}
    env.report["literals"] = []
    for unit, selected in (("url-1", [82, 83, 84, 85, 91, 93, 153, 166, 176, 182, 197, 218]),
                           ("url-2", [26, 29, 73, 74])):
        obj = env.objects[unit]
        raw = b"".join(obj.data(i) for i in selected)
        require(env.ro.count(raw) == 1, "unique concatenated URL literals")
        start = pos = env.rb + env.ro.index(raw)
        for i in selected:
            env.literals[unit, i] = pos
            pos += len(obj.data(i))
        env.report["literals"].append(dict(unit=unit, start=start, end=pos, sections=selected, sha256=digest(raw)))
    unit, = [u for u in env.objects if u.startswith("percent_encoding-") and
             any(env.objects[u].data(i).startswith(b"%00%01%02") for i, name in enumerate(env.objects[u].names)
                 if name.startswith(".rodata."))]
    obj = env.objects[unit]
    i, = [i for i, s in enumerate(obj.names) if s.startswith(".rodata.") and obj.data(i).startswith(b"%00%01%02")]
    require(obj.data(i+1) == b"mid > len" and len(obj.data(i)) == 768, "percent encoding table")
    data = obj.data(i) + obj.data(i+1)
    require(env.ro.count(data) == 1, "whole adjacent table and bounds assertion")
    pos = env.rb + env.ro.index(data)
    env.literals[unit, i], env.literals[unit, i+1] = pos, pos+768
    env.report["literals"].append(dict(unit=unit, start=pos, end=pos+len(data), sections=[i, i+1], sha256=digest(data)))
    demangler, = [obj for u, obj in env.objects.items() if u.startswith("rustc_demangle-")]
    section, = [i for i, s in enumerate(demangler.names) if s == ".rodata.cst4" and b"for<" in demangler.data(i)]
    require(demangler.sec[section][9] == 4, "merge size")
    words = demangler.data(section)
    anchors = {}
    for offset in range(0, len(words), 4):
        word = words[offset:offset+4]
        if env.ro.count(word) == 1:
            anchors[word.hex()] = env.ro.index(word)+env.rb
    require(len(anchors) >= 3, "independent .rodata.cst4 markers")
    env.report["cst4_anchors"] = anchors
    obj = env.objects["url-1"]
    section = obj.names.index(".rodata.cst16")
    fragments = obj.data(section)
    env.cst16 = {}
    for offset in range(0, len(fragments), 16):
        chunk = fragments[offset:offset+16]
        if env.ro.count(chunk) == 1:
            env.cst16[chunk] = env.ro.index(chunk)+env.rb
    require(len(env.cst16) >= 14, "independent .rodata.cst16 markers")
    env.report["switches"], env.report["icu"], env.report["merged"] = [], [], {}


def icu_data(env, unit, i):
    o = env.objects[unit]
    data = o.data(i)
    children = []
    for pos, kind, (name, _, j, v), add in o.relocations(i):
        u, idx, b = resolve(env, unit, name, j, v)
        raw = env.objects[u].data(idx)
        require(kind == 1 and b == add == 0 and env.ro.count(raw) == 1, "ICU data blob")
        children.append(dict(offset=pos, start=env.rb+env.ro.index(raw), length=len(raw), sha256=digest(raw)))
    start, = [a-children[0]["offset"] for a, d in env.relative.items() if d == children[0]["start"]
              and a >= env.rbase and env.relro[a-env.rbase:a-env.rbase+len(data)] == data
              and all(env.relative.get(a+c["offset"]) == c["start"] for c in children)]
    env.report["icu"].append(dict(unit=unit, section=i, start=start, sha256=digest(data), children=children))
    return start


def data_address(env, unit, i, va, u, j, v):
    o = env.objects[u]
    name, data = o.names[j], o.data(j)
    if (u, j) in env.table:
        return env.table[u, j]+v
    if (u, j) in env.literals:
        return env.literals[u, j]+v
    if name.startswith(".data.rel.ro"):
        require(v == 0, "unexpected data addend")
        if u.startswith("idna-"):
            return icu_data(env, u, j)
        dest, = uw.addresses(env, o, j, v)
        return dest
    if name.startswith(".rodata._ZN"):
        require(u == unit and v == 0, "switch owner")
        dest, report = uw.table(env, o, i, j, va)
        env.report["switches"].append(dict(va=va, section=j, **report))
        return dest
    if name.startswith(".rodata.str1.1"):
        raw = data[v:data.index(0, v)+1]
        require(env.ro.count(b"\0"+raw, 0, min(env.cst16.values())-env.rb) == 1, "full merged string")
        dest = env.rb+env.ro.index(b"\0"+raw)+1
    else:
        require(name.startswith(".rodata.cst"), "unhandled source data: "+name)
        width = o.sec[j][9]
        raw = data[v:v+width]
        require(width in (4, 16), "constant size")
        # Require a unique aligned element among independently located same-width constants.
        anchors = env.cst16 if width == 16 else env.report["cst4_anchors"]
        lo, hi = min(anchors.values()), max(anchors.values())
        dest, = [x for x in range(lo, hi+1, width) if env.ro[x-env.rb:x-env.rb+width] == raw]
    env.report["merged"][raw.hex()] = dest
    return dest


def rebuild(target):
    env = load(target)
    setup_helpers(env)
    setup_relro(env)
    setup_literals(env)
    records, image, controls = [], bytearray(), []
    for va, (identifier, row, unit, i) in sorted(env.rows.items()):
        o = env.objects[unit]
        raw = o.data(i)
        fields, details = [], []
        for pos, kind, (sym, _, j, value), add in o.relocations(i):
            if kind == 9 and sym in env.got:
                dest = env.got[sym]
            elif kind == 4 and sym == "_Unwind_Resume":
                dest = env.unwind
            else:
                u, k, v = resolve(env, unit, sym, j, value)
                if env.objects[u].names[k].startswith(".text."):
                    require(kind in (2, 4, 9) and v == 0, "code reference")
                    dest = helper(env, u, k)
                    if kind == 9:
                        dest, = env.slots[dest]
                else:
                    require(kind == 2, "PC-relative data")
                    dest = data_address(env, unit, i, va, u, k, v)
            fields.append((pos, dest, add))
            details.append([pos, kind, symbol(sym or o.names[j]), dest, add])
        code = db.prior.apply_pc32(raw, va, fields)
        expected = env.text[va-env.base:row["end"]-env.base]
        require(digest(expected) == row["target_body_sha256"], "target digest")
        require(code == expected, f"raw mismatch {identifier}")
        if row["raw_equal"]:
            controls.append(dict(id=identifier, sha256=digest(code), bytes=len(code)))
            continue
        off, dest, add = fields[0]
        wrong = db.prior.apply_pc32(raw, va, [(off, dest+1, add), *fields[1:]])
        require(wrong != expected, "incorrect destination passed")
        build = dict(unit=unit, symbol=symbol(o.names[i][6:]), section_index=i, fields=details,
                     control_offset=off, control_sha256=digest(wrong))
        records.append(dict(id=identifier, start=va, end=row["end"], offset=len(image), fde=env.frames[va]["fde"],
                            sha256=digest(code), unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(x == y for x, y in zip(raw, expected)), builds=[build]))
        image.extend(code)
    require(len(records) == 27, "URL denominator")
    report = dict(target_sha256=db.prior.TARGET, lock_sha256=LOCK, core_sha256=uw.z.CORE, alloc_sha256=uw.ALLOC,
                  std_census_sha256=uw.z.CENSUS, jemalloc_sha256=JEM, wave19_sha256=W19, censuses=CENSUSES,
                  previous_matches=controls, **env.report, code_bytes=len(image), code_sha256=digest(image),
                  source_placement_fields=["offset", "ELF relocation type", "symbol or section", "destination VA", "addend"],
                  records=records)
    return {"linked-code.bin": image, "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args.target_dir).items():
        if args.output_dir:
            (args.output_dir / path).write_bytes(content)
        else:
            require((PACKET / path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
