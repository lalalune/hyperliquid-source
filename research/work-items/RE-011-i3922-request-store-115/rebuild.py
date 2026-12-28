"""RE-011 #3922. Static replay and offline Rust rebuild for node #115's request store. MIT."""
import argparse
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, loads_evidence, require
import unwind_compare_115 as unwind

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PROBE = PACKETS / "RE-011-i3918-evm-logdata-drops-raw-equal-115"
IP = PACKETS / "RE-011-i3922-request-ip/harness/src/main.rs"
ARCHIVE = PACKETS / "RE-011-i3922-fee-range-drop/arc.rs"
INPUTS = [IP, ARCHIVE, *(PROBE / p for p in ("Cargo.toml", "Cargo.lock", "lib.rs"))]
SNAPSHOT, CONTEXT, STORE_DROP = 0x232ae70, 0x2a06530, 0x29e4c10
TABLE_DROPS = {SNAPSHOT: 0x22fc9b0, CONTEXT: 0x29f5570}
SYMBOLS = {SNAPSHOT: "8database8snapshot17h", CONTEXT: "7context17h",
           STORE_DROP: "drop_in_place$LT$collect..Store$GT$"}
TABLE = "drop_in_place$LT$collect..Table$GT$"
IP_CALLERS = [0x2a201c9, 0x2a233bb, 0x2a2395a, 0x2a248d9, 0x2a26800, 0x2a26daa,
              0x2a28360, 0x2a2892e, 0x2a28ce0, 0x2a2935d, 0x2a297c6, 0x2a29d88, 0x2a2cbef]
GOT = {"_rjem_malloc": (0x64df480, 0x6355830), "_rjem_sdallocx": (0x64df4a0, 0x635de30),
       "handle_error": (0x64df498, 0x141e264), "panic_in_cleanup": (0x64df4c0, 0x1680cab),
       "drop_slow": (0x64e20f0, 0x1697b60), "memcpy": (0x64df508, "memcpy")}
BLOB, DOC = HERE / "bodies.bin", HERE / "records.json"


def source():
    # Replace only the earlier opaque Store, snapshot and entry point. Keep the
    # complete type map, error layout and request-IP caller from the prior probe.
    old = IP.read_text(encoding="utf-8")
    return (old[:old.index("pub struct Store")] +
            old[old.index("#[repr(align(16))]"):old.index("fn main()")] +
            (HERE / "store.rs").read_text(encoding="utf-8"))


def inputs():
    return {**{str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in INPUTS},
            "store.rs": digest((HERE / "store.rs").read_bytes()),
            "assembled": digest(source().encode())}


def dependencies(cache):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
                    "--manifest-path", PROBE / "Cargo.toml", "--target-dir", cache, "-j2"],
                   env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO="thin"), check=True)
    return cache / "release/deps"


def extract(data, select):
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(data))
    unit = unwind.Object(data)
    result = {}
    for names, sec, pos, size in unit.functions():
        name = names[0]
        key = select(name)
        if key is None:
            continue
        code, mask = unit.body(sec, pos, size)
        text = elf.get_section(sec)
        require(pos == 0 and code == text.data(), "whole function section")
        table = elf.get_section_by_name(".rela" + text.name)
        refs = []
        for rel in table.iter_relocations() if table else []:
            symbol = elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"])
            sym = symbol.name or elf.get_section(symbol["st_shndx"]).name.removeprefix(".text.")
            field = dict(offset=rel["r_offset"], kind=rel["r_info_type"],
                         addend=rel["r_addend"], symbol=sym)
            if field["kind"] == 2:
                section = elf.get_section(symbol["st_shndx"])
                require(section.name == ".rodata.cst16", "SIMD section")
                at = symbol["st_value"]
                field["constant"] = section.data()[at:at+16].hex()
            refs.append(field)
        require(sorted(mask) == sorted((r["offset"], 4) for r in refs), "ELF relocation mask")
        require(key not in result, "duplicate symbol")
        frame = unit.frame(sec, pos)
        result[key] = name, code, refs, frame
    return result


def select(name):
    if TABLE in name:
        return "table"
    return next((a for a, s in SYMBOLS.items() if s in name), None)


def build(deps, negative=False, tests=False):
    allocator, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        src = source()
        if negative:
            # Reverse two 40-byte tables with identical ownership and layout.
            src = src.replace("src.clone()", "Store { first: src.second.clone(), "
                              "second: src.first.clone(), third: src.third.clone() }")
        (path / "collect.rs").write_text(src, encoding="utf-8")
        common = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]
        subprocess.run([*common, "--crate-type=rlib", "--crate-name=archive", "-Cembed-bitcode=yes",
                        ARCHIVE, "-o", "libarchive.rlib"], cwd=path, check=True)
        flags = [*common, "-Ccodegen-units=2", "-L", f"dependency={deps}", "--extern",
                 f"tikv_jemallocator={allocator}", "--extern", "archive=libarchive.rlib",
                 "-Cllvm-args=-inline-threshold=180", "collect.rs"]
        if tests:
            subprocess.run([*flags, "--test", "-o", "test-store"], cwd=path, check=True)
            subprocess.run(["./test-store", "--test-threads=1"], cwd=path, check=True)
        subprocess.run([*flags, "-Clto=thin", "-Csave-temps", "-Clinker=true"], cwd=path, check=True)
        found = {}
        for obj in sorted(path.glob("collect.collect*.rcgu.o")):
            unit = extract(obj.read_bytes(), select)
            # Each CGU contains its own local monomorphization of drop(Table).
            owner, = set(unit).intersection(TABLE_DROPS)
            unit[TABLE_DROPS[owner]] = unit.pop("table")
            require(not found.keys() & unit.keys(), "duplicate body")
            found.update(unit)
        require(set(found) == set(SYMBOLS) | set(TABLE_DROPS.values()), "object selection")
        return found


def raw(target, section, va, size):
    start = target._offset(section, va)
    require(target._offset(section, va + size - 1) == start + size - 1, "section extent")
    return target.data[start:start+size]


def dynamic(target, section, address, kind, name):
    table = target.secs[section]
    pos = table["offset"]
    info, = [i for slot, i, add in struct.iter_unpack("<QQq", target.data[pos:pos+table["size"]])
             if slot == address and add == 0]
    names = list(target._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == kind and names[info >> 32][0] == name, "dynamic symbol")


def roots(t):
    dynamic(t, ".rela.dyn", 0x64df508, 6, "memcpy")
    dynamic(t, ".rela.plt", 0x64ee178, 7, "_Unwind_Resume")
    require(raw(t, ".plt", 0x63f0a50, 6) == b"\xff\x25" + struct.pack("<i", 0x64ee178-0x63f0a56),
            "unwind PLT")
    for slot, va in GOT.values():
        if isinstance(va, int):
            require(int(t.slots[slot], 16) == va, "GOT resolution")
    calls = []
    for site, dest in [(s, CONTEXT) for s in IP_CALLERS] + [(0x2a0654c, SNAPSHOT)]:
        code = raw(t, ".text", site, 5)
        require(code == b"\xe8" + struct.pack("<i", dest - site - 5), "caller reference")
        calls.append(dict(site=site, destination=dest, bytes=code.hex()))
    return calls


def bind(t, start, code, refs, names):
    fields = []
    for field in refs:
        sym, off = field["symbol"], field["offset"]
        require(field["addend"] == -4 and code[off:off+4] == bytes(4), "nonblank relocation")
        if sym.startswith(".LCPI"):
            ref, dest, kind = 0x4557f0, 0x4557f0, 2
            require(start == CONTEXT and field["constant"] == raw(t, ".rodata", ref, 16).hex(),
                    "TypeId control vector")
        elif sym == "_Unwind_Resume":
            ref, dest, kind = 0x63f0a50, "_Unwind_Resume", 4
        elif TABLE in sym:
            ref = TABLE_DROPS[{SNAPSHOT: SNAPSHOT, STORE_DROP: CONTEXT}[start]]
            dest, kind = ref, 4
            require(names[ref] == sym, "local Table cleanup")
        elif sym in names.values():
            ref, = [a for a, name in names.items() if name == sym]
            dest, kind = ref, 4
        else:
            (ref, dest), = [v for fragment, v in GOT.items() if fragment in sym]
            kind = 9
        require(field["kind"] == kind, "relocation kind")
        fields.append(dict(field, reference=ref, destination=dest))
    return fields


def placed(start, code, fields):
    out = bytearray(code)
    for field in fields:
        off = field["offset"]
        struct.pack_into("<i", out, off, field["reference"] + field["addend"] - start - off)
    return bytes(out)


def reject(code, body, fields):
    try:
        result = compare(code, body, fields)
    except ValueError:
        return
    require(not result["relocation_qualified"], "negative control accepted")


def verify_body(t, start, code, fields, frame):
    extent = t.fdes[start]
    body = raw(t, ".text", start, extent["end"] - start)
    stats = compare(code, body, fields)
    require(stats["relocation_qualified"] and placed(start, code, fields) == body,
            f"body or reference drift at {start:#x}")
    target = t.frame(start)
    mode = unwind.cause(frame, target)
    require(mode in ("equal", "padding") and frame["sites"] == target["sites"]
            and frame["filters"] == target["filters"], f"exception tables at {start:#x} ({mode})")
    equal_size = [a for a, f in t.fdes.items() if f["end"] - a == len(code)]
    matches = sorted(a for a in equal_size
                     if compare(code, t.body(a, len(code)), fields)["relocation_qualified"])
    require(start in matches, "FDE candidates")
    reject(code[:-1], body, fields)
    reject(bytes([code[0] ^ 1]) + code[1:], body, fields)
    for i, field in enumerate(fields):
        reject(code, body, fields[:i] + fields[i+1:])
        wrong = dict(field, reference=field["reference"]+1)
        require(placed(start, code, fields[:i] + [wrong] + fields[i+1:]) != body, "wrong binding")
    return dict(start=start, end=extent["end"], fde=extent, comparison=stats,
                target_body_sha256=digest(body), source_body_sha256=digest(code),
                relocations=fields, unwind=mode, source_frame=frame,
                target_cfa=target["cfa"].hex(), equal_length=len(equal_size), matches=matches)


def frame_decode(obj):
    frame = dict(obj)
    for key in ("cfa", "cie", "lsda"):
        if frame[key] is not None:
            frame[key] = bytes.fromhex(frame[key])
    if frame["types"] is not None:
        frame["types"] = tuple(frame["types"])
    if frame["sites"] is not None:
        frame["sites"] = [tuple(site) for site in frame["sites"]]
        frame["filters"] = {int(i): tuple(chain) for i, chain in frame["filters"].items()}
    return frame


def encode(value):
    return (json.dumps(value, default=bytes.hex, sort_keys=True, indent=1) + "\n").encode()


def proof(t, functions, control):
    names = {a: v[0] for a, v in functions.items()}
    rows, blob = [], bytearray()
    for a in [*SYMBOLS, *TABLE_DROPS.values()]:
        sym, code, refs, frame = functions[a]
        require((SYMBOLS.get(a) or TABLE) in sym, "symbol role")
        fields = bind(t, a, code, refs, names)
        row = verify_body(t, a, code, fields, frame)
        if a == SNAPSHOT:
            require(row["matches"] == [SNAPSHOT] and len(fields) == 13, "snapshot attribution")
        rows.append(dict(row, symbol=sym, source_offset=len(blob)))
        blob.extend(code)
    name, code, refs = control
    target = t.body(SNAPSHOT, t.fdes[SNAPSHOT]["end"] - SNAPSHOT)
    reject(code, target, refs)
    negative = dict(symbol=name, code=code.hex(), fields=refs, size=len(code),
                    comparison=compare(code, target, refs) if len(code) == len(target) else "extent")
    doc = dict(packet=HERE.name, issue=3922, component="evm-rpc", target_sha256=SHA,
               compiler="rustc 1.95.0 (59807616e 2026-04-14)", inputs=inputs(),
               snapshot_start=SNAPSHOT, records=rows, calls=roots(t), swapped_tables=negative)
    return encode(doc), bytes(blob)


def replay(t):
    doc, data = loads_evidence(DOC.read_bytes()), BLOB.read_bytes()
    functions = {}
    for row in doc["records"]:
        start = row["start"]
        at = row["source_offset"]
        refs = [{k: v for k, v in f.items() if k not in ("reference", "destination")}
                for f in row["relocations"]]
        functions[start] = (row["symbol"], data[at:at+row["end"]-start], refs,
                            frame_decode(row["source_frame"]))
    neg = doc["swapped_tables"]
    control = neg["symbol"], bytes.fromhex(neg["code"]), neg["fields"]
    require(proof(t, functions, control) == (DOC.read_bytes(), data), "evidence drift")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = unwind.load_target()
    require(digest(t.data) == SHA, "target digest")
    print(HERE.name, "Linux x86-64 node #115", SHA, flush=True)
    if args.rebuild or args.write:
        version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
        print(version, flush=True)
        require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "rustc pin")
        (ROOT / "work").mkdir(exist_ok=True)
        deps = dependencies(ROOT / "work/i3922-request-store-115")
        control = build(deps, negative=True)[SNAPSHOT][:3]
        doc, data = proof(t, build(deps, tests=True), control)
        require((doc, data) == proof(t, build(deps), control), "second build")
        print("two fresh compilations agree", digest(data))
        if args.write:
            BLOB.write_bytes(data)
            DOC.write_bytes(doc)
        require((doc, data) == (DOC.read_bytes(), BLOB.read_bytes()), "rebuild drift")
    replay(t)
    doc = loads_evidence(DOC.read_bytes())
    for row in doc["records"]:
        stats = row["comparison"]
        print("snapshot" if row["start"] == SNAPSHOT else "prior", hex(row["start"]), hex(row["end"]),
              stats["bytes"], "bytes", stats["raw_equal_bytes"], "raw equal",
              stats["equal_non_relocation_bytes"], "equal outside", len(row["relocations"]),
              "fields", row["unwind"], "unwind,", len(row["matches"]), "of", row["equal_length"])
    print("verified 13 callers, context to snapshot, SIMD constant, local cleanups, GOT and PLT")
    print("rejected shortened extent, opcode, each omitted field, each shifted binding and",
          doc["swapped_tables"]["size"], "byte swapped-table build")


if __name__ == "__main__":
    main()
