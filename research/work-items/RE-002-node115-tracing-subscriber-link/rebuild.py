"""Link tracing-core subscriber methods and adjacent Rust helpers on the authenticated node 115 ELF."""
import argparse
from collections import defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import tempfile
import tarfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "RE-002-node115-openssl-error-link/rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "5c722b0d2c2eed3806aa322b6b97c3be6b68d138c0c489e20e0d806ff4e5d573":
    raise ValueError("linker changed")
prior = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
db, uw, require, digest = prior.db, prior.uw, prior.require, prior.digest
LOCK = "1b9fbcc1863aa56e8587e16ba5a1baf8f01196cc6a06947b1c58a6ece68621d3"
FORMATTERS = "688ddfc0e1f40c990113c06f07989764b543db9f5aaf36acff0ea0c20c632f24"
END = 0x5d00970
ARCHIVE = "b9d12581f227e93f094d3af2ae690a574abb8a2b9b7a96e7cfe9647b2b617678"


def load(args):
    e = SimpleNamespace(report={}, slots=defaultdict(list), dynamic={}, by_length=defaultdict(list))
    db.checked(HERE / "probe/Cargo.lock", LOCK)
    with tarfile.open(fileobj=io.BytesIO(db.checked(args.crate, ARCHIVE)), mode="r:gz") as archive:
        e.files = {name: archive.extractfile("tracing-core-0.1.34/src/"+name).read().splitlines()
                   for name in ("callsite.rs", "dispatcher.rs")}
        require(archive.extractfile("tracing-core-0.1.34/LICENSE").read() == (HERE / "TRACING-LICENSE").read_bytes(),
                "tracing-core license")
    records = json.loads(db.checked(args.registry, prior.REGISTRY))["windows"]
    e.old = [r for r in records if r["start"] < END and r["end"] > 0x5cfff60]
    e.sections, e.raw = {}, {}
    selected = {
        "0": [14, 16, 18, 23, 25, 57, 59, 61],
        "1": [16, 22, 24, 30],
        "2": [14, 15, 16, 17, 19, 20, 21, 22, 23, 24, 25, 28, 33, 37],
        "3": [3, 4, 5],
        "6": [3, 5, 6, 10, 13, 16, 31, 32, 33, 34, 36, 37],
        "std": [55, 114, 500, 527, 539],
    }
    directory = args.target_dir / "x86_64-unknown-linux-gnu/release/deps"
    for unit, indices in selected.items():
        crate, number = ("std", "0") if unit == "std" else ("tracing_core", unit)
        f, = sorted(directory.glob(f"traceprobe-*.{crate}-*-cgu.{number}.rcgu.o.rcgu.o"))
        obj = db.Object(f.read_bytes())
        for i in indices:
            key = unit+":"+str(i)
            e.raw[key] = obj.data(i)
            fields = [(p, k, sym or obj.names[j], j, v, add) for p, k, (sym, _, j, v), add in obj.relocations(i)]
            e.sections[key] = dict(unit=crate+"-"+number, section=i, name=obj.names[i], alignment=obj.sec[i][8],
                                   fields=fields)
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    e.frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    for va, f in e.frames.items():
        e.by_length[f["end"]-va].append(va)
    elf = e.elf = ELFFile(io.BytesIO(node))
    for name, area, base in [(".text", "text", "base"), (".rodata", "ro", "rb"), (".data.rel.ro", "tables", "tb")]:
        sec = elf.get_section_by_name(name)
        setattr(e, area, sec.data())
        setattr(e, base, sec["sh_addr"])
    lo, hi = db.bounds(elf, ".got")
    e.relative = {}
    dyn = elf.get_section_by_name(".dynsym")
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        p = r["r_offset"]
        if r["r_info_type"] == 8:
            e.relative[p] = r["r_addend"]
            if lo <= p < hi:
                e.slots[r["r_addend"]].append(p)
        elif r["r_info_type"] == 6:
            e.dynamic[dyn.get_symbol(r["r_info_sym"]).name] = p
    jumps = [dyn.get_symbol(r["r_info_sym"]).name for r in elf.get_section_by_name(".rela.plt").iter_relocations()]
    e.unwind = db.bounds(elf, ".plt")[0]+16*(jumps.index("_Unwind_Resume")+1)
    return e


def expected(e, va):
    return e.text[va-e.base:e.frames[va]["end"]-e.base]


def shapes(e, key):
    raw = e.raw[key]
    offsets = [p for p, *_ in e.sections[key]["fields"]]
    regions = list(zip([0]+[p+4 for p in offsets], offsets+[len(raw)]))
    return [va for va in e.by_length[len(raw)] if
            all(raw[a:b] == e.text[va-e.base+a:va-e.base+b] for a, b in regions)]


def helper_slots(e):
    # First resolve std::process::abort through an independently linked internal callee.
    ab = e.dynamic["abort"]
    inner = shapes(e, "std:539")
    functions = [v for v in inner if db.prior.apply_pc32(e.raw["std:539"], v, [(6, ab, -4)]) == expected(e, v)]
    calls = [v for v in shapes(e, "std:500") if v in e.slots]
    caller, dest = [(v, t) for v in calls for t in functions if
                    db.prior.apply_pc32(e.raw["std:500"], v, [(5, t, -4)]) == expected(e, v)][0]
    require(sum(db.prior.apply_pc32(e.raw["std:500"], v, [(5, t, -4)]) == expected(e, v)
                for v in calls for t in functions) == 1, "unique std abort pair")
    abort, = e.slots[caller]
    e.report["abort"] = dict(external=ab, inner=inner, alternatives=calls, caller=caller, dest=dest, got=abort)
    # Two independent std sections have just the panic counter, syscall and TLS check.
    check, = [v for v in shapes(e, "std:527") if v in e.slots]
    tls, = e.slots[check]
    lo, hi = db.bounds(e.elf, ".bss")
    choices = [p for va, slots in e.slots.items() if lo <= va < hi and va % 8 == 0 for p in slots]
    witnesses = []
    for key in ("std:55", "std:114"):
        fields = e.sections[key]["fields"]
        require([f[1] for f in fields] == [9, 9, 9] and fields[0][2].endswith("GLOBAL_PANIC_COUNT")
                and fields[1][2] == "syscall" and fields[2][2].endswith("is_zero_slow_path"), "panic witnesses")
        found = []
        for va in shapes(e, key):
            for p in choices:
                trial = [(r[0], d, r[5]) for r, d in zip(fields, [p, e.dynamic["syscall"], tls])]
                if db.prior.apply_pc32(e.raw[key], va, trial) == expected(e, va):
                    found.append([va, p])
        require(found, "panic witness")
        witnesses.append(found)
    counter, = {p for group in witnesses for _, p in group}
    e.report["panic"] = dict(counter=counter, bss=e.relative[counter], alternatives=len(choices),
                             witnesses=witnesses, tls=check, tls_got=tls)
    names = {f[2] for k, rec in e.sections.items() for f in rec["fields"] if f[1] == 9 and not k.startswith("std:")}
    e.got = {}
    std = json.loads(db.checked(HERE.parent / "RE-002-node115-std-census/census.json", uw.z.CENSUS))["records"]
    jem = json.loads(db.checked(HERE.parent / "RE-002-node115-jemalloc-source-link/linked-comparison.json",
                                 prior.url.JEM))["records"]
    for name in sorted(names):
        if name in e.dynamic:
            e.got[name] = e.dynamic[name]
        elif name.endswith("GLOBAL_PANIC_COUNT"):
            e.got[name] = counter
        elif name.endswith("is_zero_slow_path"):
            e.got[name] = tls
        elif name.endswith("7process5abort"):
            e.got[name] = abort
        elif name in e.sections["0:18"]["name"]:
            e.got[name], = e.slots[e.placed["0:18"]]
        else:
            if name == "_rjem_sdallocx":
                row, = [r for r in jem if r["builds"][0]["symbol"] == name]
                sha = row["sha256"]
            else:
                row, = [r for r in std if r["symbol"] == name or name in r.get("aliases", [])]
                sha = row["target_body_sha256"]
            require(digest(expected(e, row["start"])) == sha, "external helper")
            e.got[name], = e.slots[row["start"]]
    e.report["got"] = {prior.url.symbol(k): v for k, v in e.got.items()}


def place(e):
    e.placed = {}
    for start, order in [(0x5cfff60, ["0:14", "0:16", "0:18", "0:23", "0:25"]), (0x5d001c0, ["1:16", "1:22", "1:24"]),
                         (0x5d00680, ["2:"+str(i) for i in (14, 15, 17, 19, 20, 21, 22, 23, 24, 25)]
                          + ["3:3", "3:4", "3:5"]+["6:"+str(i) for i in (3, 5, 6, 10, 13, 16, 31)])]:
        cursor = start
        for key in order:
            align = e.sections[key]["alignment"]
            cursor = (cursor+align-1) & -align
            require(cursor in shapes(e, key), "source extent and FDE "+key)
            e.placed[key] = cursor
            cursor += len(e.raw[key])
    require((cursor+15) & -16 == END, "final endpoint")
    # Verify both 0.1.34 line and column pairs before applying the vendor path lengths.
    constants = {}
    for key, basename in [("1:30", b"callsite.rs"), ("2:28", b"dispatcher.rs")]:
        path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tracing-core/src/"+basename
        require(e.ro.count(path) == 1, "source path")
        lines = e.files[basename.decode()]
        if key == "1:30":
            line, = [i-1 for i, text in enumerate(lines) if b"Attempted to register a " in text]
            column = lines[line-1].index(b"assert_ne!")+1
        else:
            line, = [i+1 for i, text in enumerate(lines) if b"let default = self.0.default.borrow();" in text]
            column = lines[line-1].index(b"borrow()")+1
        constants[key] = struct.pack("<QQII", 0, len(path), line, column)
        require(constants[key][16:] == e.raw[key][16:], "emitted location and crate source")
        constants[key+"-file"] = e.rb+e.ro.index(path)
    group = ["0:57", "0:59", "0:61", "1:30", "2:28", "2:33", "2:37", "6:34", "6:37"]
    layout = b"".join(constants.get(k, e.raw[k]) for k in group)
    require(e.tables.count(layout) == 1, "unique whole RELRO group")
    cursor = first = e.tb+e.tables.index(layout)
    for key in group:
        e.placed[key] = cursor
        cursor += len(e.raw[key])
    for key in ("1:30", "2:28"):
        require(e.relative[e.placed[key]] == constants[key+"-file"], "tracing source location")
    require(e.relative[e.placed["0:57"]+24] == e.relative[e.placed["0:59"]+24] == e.placed["1:16"],
            "assertion vtables")
    require(e.relative[e.placed["0:61"]+24] in e.frames, "Arguments formatter")
    methods = []
    for pos, k, name, section, value, add in e.sections["2:33"]["fields"]:
        if section:
            key = "2:"+str(section)
        else:
            key, = [a for a in ("6:5", "6:31") if name in e.sections[a]["name"]]
        address = e.relative[e.placed["2:33"]+pos]
        require(k == 1 and add == value == 0 and address == e.placed[key], "method pointer")
        methods.append([pos, key, address])
    require(len(methods) == 16 and e.relative[e.placed["2:37"]+16] == e.placed["2:33"], "Subscriber")
    literal = e.relative[e.placed["2:37"]+8]
    require(literal+len(e.raw["6:32"]) == e.relative[e.placed["6:34"]] and
            e.ro[literal-e.rb:literal-e.rb+89] == e.raw["6:32"]+e.raw["6:33"], "abort literals")
    e.placed["6:32"] = literal
    file = e.relative[e.placed["6:37"]]
    require(e.ro[file-e.rb:file-e.rb+73] == e.raw["6:36"][:-1], "std path")
    e.report["relro"] = dict(first=first, stop=cursor, sha256=digest(layout), methods=methods,
                              source_locations=[constants["1:30-file"], constants["2:28-file"], file])
    require(e.raw["2:16"] not in e.ro, "NoSubscriber TypeId remains unavailable")
    e.report["unresolved"] = dict(va=e.placed["2:17"], section="2:17", reason="absent 16-byte TypeId")
    report = json.loads(db.checked(HERE.parent / "RE-002-node115-url-text-link/linked-comparison.json", FORMATTERS))
    e.digits = {}
    for key, n, value in [(76, 1, b"0123456789abcdef"), (120, 3, b"0x")]:
        address, = {r["fields"][n][1] for r in report["formatters"]}
        require(e.ro[address-e.rb:address-e.rb+len(value)] == value, "digit witnesses")
        e.digits[key] = address


def link(e, key, va):
    section = e.sections[key]
    fields, details = [], []
    for p, k, name, j, value, add in section["fields"]:
        require(k in (2, 4, 9) and value == 0 and add == -4, "source field")
        if k == 9:
            dest = e.got[name]
        elif name == "_Unwind_Resume":
            dest = e.unwind
        elif key == "1:16":
            dest = e.digits[p]
        else:
            dest = e.placed[key.split(":")[0]+":"+str(j)]
        fields.append((p, dest, add))
        details.append([p, k, prior.url.symbol(name), dest, add])
    raw, target = e.raw[key], expected(e, va)
    code = db.prior.apply_pc32(raw, va, fields)
    require(code == target, "raw comparison "+key+" "+hex(va))
    controls = []
    for i, (p, dest, add) in enumerate(fields):
        altered = fields.copy()
        altered[i] = (p, dest+1, add)
        wrong = db.prior.apply_pc32(raw, va, altered)
        require(wrong != target, "shifted field")
        controls.append([p, digest(wrong)])
    if not fields:
        wrong = bytes([code[0]^1])+code[1:]
        require(wrong != target, "single bit")
        controls.append([0, digest(wrong)])
    name = section["name"][6:].removeprefix("unlikely.")
    build = dict(unit=section["unit"], symbol=prior.url.symbol(name), section_index=section["section"], fields=details,
                 controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
    if key in ("0:14", "0:16", "1:16", "1:22", "6:13", "6:16"):
        dependency = "rust-core"
    elif key in ("6:3", "6:6", "6:10"):
        dependency = "rust-std"
    elif key == "0:18":
        dependency = "rust-alloc"
    else:
        dependency = "vendored-crates"
    rec = dict(start=va, component="foundation", dependency=dependency, fde=e.frames[va]["fde"],
               unlinked_sha256=digest(raw), sha256=digest(code), builds=[build],
               before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)))
    return rec, code


def rebuild(args, tmp):
    e = load(args)
    place(e)
    helper_slots(e)
    records, existing, image = [], [], bytearray()
    tail, layout = bytearray(), []
    for key, va in sorted(e.placed.items(), key=lambda kv: kv[1]):
        if not e.sections[key]["name"].startswith(".text.") or key == "2:17":
            continue
        rec, code = link(e, key, va)
        end = e.frames[va]["end"]
        if va >= 0x5d006c0:
            layout.append(dict(start=va, end=end, offset=len(tail)))
            tail.extend(code)
        overlaps = [r for r in e.old if r["start"] < end and r["end"] > va]
        if overlaps:
            old, = overlaps
            require(old["start"] == va and old["end"] == end and old["target_body_sha256"] == digest(code), "prior")
            rec.update(id=old["id"], length=end-va)
            if old["source"]["body_sha256"] == digest(code):
                existing.append(rec)
                continue
            rec["status"] = "upgrade"
        else:
            rec.update(id=f"node115-tracing-sub-{va:x}", end=end, status="new")
        rec["offset"] = len(image)
        image.extend(code)
        records.append(rec)
    full = uw.z.align_text(tmp, layout, tail, 0x5d006c0)
    require(full == e.text[0x5d006c0-e.base:END-e.base], "full subscriber tail")
    e.report.update(target_sha256=db.prior.TARGET, lock_sha256=LOCK, registry_sha256=prior.REGISTRY,
                    archive_sha256=ARCHIVE, formatters_sha256=FORMATTERS,
                    std_sha256=uw.z.CENSUS, jemalloc_sha256=prior.url.JEM, records=records,
                    previously_covered=existing, code_sha256=digest(image), code_bytes=len(image),
                    text_layout=dict(first=0x5d006c0, stop=END, bytes=len(full), padding=len(full)-len(tail),
                                     methods=len(layout), sha256=digest(full)))
    return {"linked-code.bin": image, "linked-text.bin": full,
            "linked-comparison.json": (json.dumps(e.report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--crate", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "changed "+name)
        print(digest(data), name)
