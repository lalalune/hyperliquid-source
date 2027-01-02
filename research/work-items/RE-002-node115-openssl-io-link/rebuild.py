"""Complete the 182-byte error constructor and lay out both adjacent OpenSSL runs in #115."""
import argparse
from collections import defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-002-node115-openssl-drop-link"
if sha256((PRIOR / "rebuild.py").read_bytes()).hexdigest() != "0dbdf704f42702da2027017b5a80b6553135ae57866624b1623a110699d752d4":
    raise ValueError("linker changed")
drop = SimpleNamespace(**runpy.run_path(str(PRIOR / "rebuild.py")))
ssl = drop.previous
uw, db, url, digest, require = ssl.uw, ssl.db, ssl.url, ssl.digest, ssl.require
DROP = "75c8cc4ed7ccfad435ff03b935a3ee4b0f08dfe7127aa88aabeaafd7fa19630e"
TRACE = "b7e5218d1179f4869529023372c5e04713f272a3267292b6e64969caf3dd70a5"
DIGITS = "688ddfc0e1f40c990113c06f07989764b543db9f5aaf36acff0ea0c20c632f24"
START = 0x5d00970


def data(args):
    db.checked(drop.PRIOR / "probe/Cargo.lock", ssl.LOCK)
    e = SimpleNamespace(slots=defaultdict(list), helpers={}, report={}, code={})
    for crate in ("tlsprobe", "std", "alloc", "core"):
        pattern = "tlsprobe.tlsprobe.*-cgu.0.rcgu.o" if crate == "tlsprobe" else f"tlsprobe.{crate}-*-cgu.0.rcgu.o.rcgu.o"
        file, = sorted(args.io_dir.glob(pattern))
        setattr(e, crate, db.Object(file.read_bytes()))
    e.registry = json.loads(db.checked(args.registry, ssl.REGISTRY))["windows"]
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    e.frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    elf = ELFFile(io.BytesIO(node))
    for section, field, base in [(".text", "text", "base"), (".data.rel.ro", "tables", "tb"), (".rodata", "ro", "rb")]:
        s = elf.get_section_by_name(section)
        setattr(e, field, s.data())
        setattr(e, base, s["sh_addr"])
    e.relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                  if r["r_info_type"] == 8}
    lo, hi = db.bounds(elf, ".got")
    for p, va in e.relative.items():
        if lo <= p < hi:
            e.slots[va].append(p)
    for directory, checksum in [(PRIOR, DROP), (drop.PRIOR, drop.REPORT)]:
        proof = json.loads(db.checked(directory / "linked-comparison.json", checksum))
        image = db.checked(directory / "linked-code.bin", proof["code_sha256"])
        for r in proof["records"]:
            va = r["start"]
            raw = image[r["offset"]:r["offset"]+e.frames[va]["end"]-va]
            require(digest(raw) == r["sha256"], "adjacent body")
            e.code[va] = raw
        if directory == PRIOR:
            source = db.checked(directory / "source-sections.bin", drop.SOURCE)[:209]
            for old in proof["previously_covered"]:
                if old["length"] != 209:
                    continue
                fields = [(p, dest, add) for p, _, _, dest, add in old["builds"][0]["fields"]]
                raw = db.prior.apply_pc32(source, old["start"], fields)
                require(digest(source) == old["unlinked_sha256"] and digest(raw) == old["sha256"], "existing drop")
                e.code[old["start"]] = raw
            e.drop = proof
        else:
            e.ssl = proof
    dyn = elf.get_section_by_name(".dynsym")
    jumps = [dyn.get_symbol(r["r_info_sym"]).name for r in elf.get_section_by_name(".rela.plt").iter_relocations()]
    e.unwind = db.bounds(elf, ".plt")[0]+16*(jumps.index("_Unwind_Resume")+1)
    require(e.unwind == e.drop["direct"]["_Unwind_Resume"], "unwind")
    return e


def target(e, va):
    return e.text[va-e.base:e.frames[va]["end"]-e.base]


def helpers(e):
    census = json.loads(db.checked(HERE.parent / "RE-002-node115-std-census/census.json", uw.z.CENSUS))["records"]
    for i in (11, 19):
        for _, k, (name, _, _, _), _ in e.tlsprobe.relocations(i):
            if k == 9 and not name.startswith("_rjem_") and not name.endswith("handle_alloc_error"):
                row, = [r for r in census if name == r["symbol"] or name in r.get("aliases", [])]
                require(digest(target(e, row["start"])) == row["target_body_sha256"], "std location")
                e.helpers[name], = e.slots[row["start"]]
    for sym, (va, slot) in e.drop["helpers"].items():
        require(e.slots[va] == [slot], "drop helper")
        e.helpers[sym] = slot
    # Adjacent cold alloc sections have alignment one.
    a = e.alloc
    require("18handle_alloc_error" in a.names[15] and "raw_vec12handle_error" in a.names[17] and
            a.sec[15][8] == a.sec[17][8] == 1, "allocator order")
    next_va = e.relative[e.helpers[a.names[17].split(".text.unlikely.")[1]]]
    choices = url.candidates(e, a, 15, e.slots)
    previous, = [v for v in choices if e.frames[v]["end"] == next_va]
    e.helpers[a.names[15].split(".text.unlikely.")[1]], = e.slots[previous]
    e.report["allocation_error"] = dict(choices=choices, chosen=previous, next_va=next_va)
    # Three copies of the Custom destructor share a compiler template. The std copy
    # follows the full std::io::Error destructor in the same object.
    s = e.std
    require("error5Error" in s.names[132] and "error6Custom" in s.names[135] and s.sec[135][8] == 16,
            "std destructor order")
    options = url.candidates(e, s, 135)
    previous = url.candidates(e, s, 132)
    e.custom, = [va for va in options if any((e.frames[v]["end"]+15) & -16 == va for v in previous)]
    fields = [(p, e.helpers[name] if k == 9 else e.unwind, add)
              for p, k, (name, _, _, _), add in s.relocations(135)]
    require(len(fields) == 3 and db.prior.apply_pc32(s.data(135), e.custom, fields) == target(e, e.custom),
            "whole Custom destructor")
    e.report["custom"] = dict(options=options, chosen=e.custom,
                              previous=[v for v in previous if (e.frames[v]["end"]+15) & -16 == e.custom], fields=fields)
    # The unique SSL Error table has two earlier proofs: its Debug vtable and its drop implementation.
    pointers = e.ssl["relro"]["pointers"]
    e.table, = [pos for pos, method, _ in pointers if method == 31 and
                any(p == pos+24 and m == 49 for p, m, _ in pointers)]
    e.destructor = e.relative[e.table]
    require(e.destructor in e.code and digest(target(e, e.destructor)) == digest(e.code[e.destructor]),
            "SSL destructor")
    p = e.tlsprobe
    table = p.data(68)
    require(len(table) == 88 and e.tables[e.table-e.tb:e.table-e.tb+88] == table, "SSL table")
    rels = list(p.relocations(68))
    require("openssl..ssl..error..Error" in p.names[rels[0][2][2]] and
            [pos for pos, *_ in rels] == [0, 24, 32, 40, 48, 56, 64, 72, 80] and
            all(e.table+pos in e.relative for pos, *_ in rels), "all SSL slots")
    e.report.update(table=e.table, destructor=e.destructor)


def numeric(e):
    digits = json.loads(db.checked(HERE.parent / "RE-002-node115-url-text-link/linked-comparison.json",
                                   DIGITS))["formatters"]
    fields = []
    for pos, k, (name, _, _, _), add in e.tlsprobe.relocations(19):
        if k == 9:
            dest = e.helpers[name]
        else:
            dest, = {r["fields"][{36: 1, 82: 2, 134: 3}[pos]][1] for r in digits}
            i, v = next((i, v) for s, _, i, v in e.core.syms if s == name and i)
            width = e.core.sec[i][9] or len(e.core.data(i))
            require(e.ro[dest-e.rb:dest-e.rb+width] == e.core.data(i)[v:v+width], "digit table")
        fields.append((pos, dest, add))
    va, _, sha = e.ssl["existing_formatter"]
    code = db.prior.apply_pc32(e.tlsprobe.data(19), va, fields)
    require(digest(code) == sha and code == target(e, va), "repeated numeric formatter")
    e.code[va] = code
    e.report["formatter"] = dict(va=va, fields=fields, sha256=sha)


def rebuild(args, tmp):
    e = data(args)
    helpers(e)
    numeric(e)
    obj, fields, expanded = e.tlsprobe, [], []
    require("Error3new" in obj.names[11] and url.candidates(e, obj, 11, e.slots) == [START], "unique GOT caller")
    for p, k, (name, _, j, v), add in obj.relocations(11):
        if k == 9:
            dest = e.helpers[name]
        elif k == 2 and j == 68:
            dest = e.table
        elif k == 4 and j:
            require("drop_in_place" in obj.names[j] and "ssl..error..Error" in obj.names[j], "drop")
            dest = e.destructor
        elif k == 4 and name == "_Unwind_Resume":
            dest = e.unwind
        else:
            require(k == 4 and name == e.std.names[135][6:], "Custom")
            dest = e.custom
        require(v == 0 and add == -4, "PC relative")
        fields.append((p, dest, add))
        expanded.append([p, k, url.symbol(name or obj.names[j]), dest, add])
    raw = obj.data(11)
    code = e.code[START] = db.prior.apply_pc32(raw, START, fields)
    require(len(fields) == 11 and len(code) == 182 and code == target(e, START), "complete constructor")
    require(not any(r["start"] < START+len(code) and r["end"] > START for r in e.registry), "new method")
    controls = []
    for i, (p, dest, add) in enumerate(fields):
        trial = fields.copy()
        trial[i] = (p, dest+1, add)
        bad = db.prior.apply_pc32(raw, START, trial)
        require(bad != target(e, START), "shifted destination")
        controls.append([p, digest(bad)])
    build = dict(unit="tlsprobe-0", section_index=11, symbol=url.symbol(obj.names[11][6:]), fields=expanded,
                 controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
    record = dict(id="node115-openssl-io-5d00970", component="foundation", dependency="rust-std", status="new",
                  start=START, end=START+len(code), offset=0, fde=e.frames[START]["fde"], sha256=digest(code),
                  unlinked_sha256=digest(raw), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)),
                  builds=[build])
    trace = HERE.parent / "RE-002-node115-tracing-subscriber-link"
    proof = json.loads(db.checked(trace / "linked-comparison.json", TRACE))
    prefix = db.checked(trace / "linked-text.bin", proof["text_layout"]["sha256"])
    result = {"linked-code.bin": code}
    layouts = []
    for first, end, outfile in [(START, 0x5d00fa0, "linked-prefix.bin"), (0x5d00fb0, 0x5d01470, "linked-middle.bin")]:
        image, rows = bytearray(), []
        for va in sorted(v for v in e.frames if first <= v < end):
            rows.append(dict(start=va, end=e.frames[va]["end"], offset=len(image)))
            image.extend(e.code[va])
        layout = uw.z.align_text(tmp, rows, image, first)
        gap = len(layout)-len(image)
        if first == START:
            require(proof["text_layout"]["stop"] == first, "adjacent subscriber")
            first = proof["text_layout"]["first"]
            layout = prefix+layout
            gap += proof["text_layout"]["padding"]
        require(layout == e.text[first-e.base:end-e.base], "whole raw interval")
        layouts.append(dict(first=first, stop=end, size=len(layout), padding=gap, sha256=digest(layout), file=outfile))
        result[outfile] = layout
    e.report.update(target_sha256=db.prior.TARGET, registry_sha256=ssl.REGISTRY, lock_sha256=ssl.LOCK,
                    ssl_sha256=drop.REPORT, drops_sha256=DROP, trace_sha256=TRACE, digits_sha256=DIGITS,
                    std_sha256=uw.z.CENSUS, records=[record], layouts=layouts, code_bytes=len(code), code_sha256=digest(code))
    result["linked-comparison.json"] = (json.dumps(e.report, indent=2)+"\n").encode()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--io-dir", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        results = rebuild(args, Path(tmp))
    for name, data in results.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "changed "+name)
        print(digest(data), name)
