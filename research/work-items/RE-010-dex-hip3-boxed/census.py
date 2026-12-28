"""RE-010 #3920: copied u8, boxed Hip3Schema. Only the seed is registered."""
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
OLD = runpy.run_path("research/work-items/RE-010-dex-hip3-seed/verify.py")
HIGH, A = OLD["HIGH"], OLD["SEED"]
from tree import ELFFile, bp, digest, eh_frame_records, literal, read, require, unwind

WINDOW_PREFIX = "node115-dex-hip3-boxed-seed-"
CORE = ROOT/"src/node-runtime/vendor/serde_core-1.0.229"


def build_delta(records, bodies_sha, census_sha):
    rec, = records
    body, doc = [str((HERE/f).relative_to(ROOT)) for f in ("bodies.bin", "census.json")]
    window = dict(id=WINDOW_PREFIX+"4e17580", component="dex-registry", target="node115",
                  label="SeqDeserializer copied byte next_element_seed for Box<Hip3Schema>",
                  dependency="vendored-crates", evidence=doc, start=A, end=rec["end"],
                  source_kind="serde_core 1.0.229 with equivalent result branch, typed Rust probe",
                  boundary_basis="Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC",
                  target_body_sha256=rec["target_body_sha256"],
                  source=dict(path=body, encoding="binary", offset=0, length=rec["end"]-A,
                              body_sha256=rec["source_body_sha256"]),
                  relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(evidence_sha256={body: bodies_sha, doc: census_sha}, windows=[window])


def variant():
    src = (CORE/"src/de/value.rs").read_text(encoding="utf-8")
    expr = "                seed.deserialize(value.into_deserializer()).map(Some)"
    require(src.count(expr) == 1 and "self.count += 1;" in src.splitlines()[1095], "upstream source")
    return src.replace(expr, """                let r = seed.deserialize(value.into_deserializer());
                if r.is_ok() { return Ok(r.ok()); }
                r.map(Some)""")


def build(dest):
    core = dest/"serde_core"
    shutil.copytree(CORE, core)
    (core/"src/de/value.rs").write_text(variant(), encoding="utf-8")
    prefix = "/home/ubuntu/hl/code_Mainnet/z_vendor/"
    flags = ["-C", "save-temps", "-C", "symbol-mangling-version=v0", "-C", "llvm-args=-import-instr-limit=70",
             f"--remap-path-prefix={core}={prefix}serde_core",
             f"--remap-path-prefix={ROOT}/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2={prefix}hashbrown-0.15.2"]
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(dest),
               CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
    subprocess.run(["cargo", "+1.95.0", "build", "--config", f'patch.crates-io.serde_core.path="{core}"',
                    "--release", "--offline", "--locked", "-j5"], cwd=HIGH["HARNESS"], env=env, check=True)


def compile_seed(dest):
    require((dest/"serde_core/src/de/value.rs").read_text(encoding="utf-8") == variant(), "source branch")
    deps = dest/"release/deps"
    out = dest/"seed-objects"
    out.mkdir(exist_ok=True)
    cmd = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Csave-temps",
           "-Ccodegen-units=3", "-Cllvm-args=-threads=1", "-Clto=thin", "-Csymbol-mangling-version=v0",
           "--emit=link", "--out-dir", str(out), "-Cllvm-args=-import-instr-limit=70", "-L", f"dependency={deps}"]
    for name in ("serde", "rmp_serde", "alt_state_decode", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        cmd.extend(["--extern", f"{name}={lib}"])
    subprocess.run(cmd+["--crate-name", "seed", str(HERE/"seed.rs")], check=True)
    defs = {}
    for path in sorted(out.glob("seed.*.rcgu.o")):
        o = ELFFile(io.BytesIO(path.read_bytes()))
        for y in o.get_section_by_name(".symtab").iter_symbols():
            if y["st_info"]["type"] == "STT_FUNC" and isinstance(y["st_shndx"], int):
                defs[y.name] = o, o.get_section(y["st_shndx"]), y
    return defs


def canonical(name):
    # Local Cargo paths affect v0 crate disambiguators.
    # Their length also moves the v0 back-references (B<base62>_).
    name = re.sub(r"B[0-9a-zA-Z]*_", "B_", re.sub(r"Cs[0-9a-zA-Z]+_", "Cs_", name))
    return re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", name)


def collect(dest):
    raw = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == HIGH["SHA"], "node #115")
    elf = ELFFile(io.BytesIO(raw))
    frames = {r["start"]: r for r in eh_frame_records(raw)[1]}
    dyn = elf.get_section_by_name(".rela.dyn")
    relative = {o: v for o, k, v in struct.iter_unpack("<QQq", dyn.data()) if k == 8}
    # The same patched crate in the full harness is a separate negative control.
    batch = []
    for path in sorted((dest/"release/deps").glob("alt_state_decode_bin-*.rcgu.o.rcgu.o")):
        data = path.read_bytes()
        if b"next_element_seed" not in data or b"Hip3Schema" not in data:
            continue
        obj = ELFFile(io.BytesIO(data))
        for y in obj.get_section_by_name(".symtab").iter_symbols():
            if y["st_info"]["type"] == "STT_FUNC" and isinstance(y["st_shndx"], int) and all(
                    t in y.name for t in ("next_element_seed", "Hip3Schema", "Copied", "Box")):
                other = obj.get_section(y["st_shndx"]).data()
                require(y["st_value"] == 0 and y["st_size"] == len(other), "batch symbol")
                batch.append(dict(length=len(other), source=digest(other)))
    require(len(batch) == 1 and batch[0]["length"] == 315, ("batch control", batch))
    print("full harness extent mismatch", batch[0]["length"], 320, batch[0]["source"])
    defs = compile_seed(dest)
    name, = [n for n in defs if all(t in n for t in ("next_element_seed", "Hip3Schema", "Copied", "Box"))]
    obj, sec, symbol = defs[name]
    src = sec.data()
    frame = frames[A]
    tgt = read(elf, A, frame["end"]-A, ".text")
    require(symbol["st_value"] == 0 and symbol["st_size"] == len(src) == len(tgt) == 320, "extent")
    fields = list(HIGH["fields"](obj, sec))
    rows = [dict(r, symbol=canonical(r["symbol"])) for r, _ in fields]
    metric = bp.compare(src, tgt, rows)
    require(metric["relocation_qualified"] and len(rows) == 10, metric)
    eh = unwind(elf, frame, name, obj, sec)
    record = dict(start=A, end=frame["end"], frame=frame, symbol=canonical(name), unwind=eh,
                  source_offset=0, target_body_sha256=digest(tgt), source_body_sha256=digest(src),
                  comparison=metric, relocations=rows)
    print("node #115", HIGH["SHA"])
    print(hex(A), len(src), "raw", metric["raw_equal_bytes"], "fixed", metric["non_relocation_bytes"],
          "fields", len(rows), "CIE CFI LSDA pass")
    print("error copy", src[0x90:0xb4].hex())
    caller = read(elf, 0x483998e, 5, ".text")
    require(caller[0] == 0xe8 and 0x4839993+struct.unpack_from("<i", caller, 1)[0] == A, "visitor")
    sites = OLD["SITES"][A].copy()
    placed = bytearray(src)
    helpers = {}
    for r, item in fields:
        i, k, key = r["offset"], r["kind"], r["symbol"]
        v = sites.pop(i)
        require(r["addend"] == -4 and not r["symbol_offset"] and src[i:i+4] == bytes(4), "RELA")
        struct.pack_into("<i", placed, i, v-A-i-4)
        if v == 0x649cef8:
            require(k == 2, "Location field")
            location = literal(obj, item, elf, v, relative)
            require(location[1:3] == [1096, 17], "counter")
            print("overflow", hex(v), *location)
            continue
        if v == 0x64df508:
            require(k == 9 and key == "memcpy", "memcpy")
            slot, = [x for x in dyn.iter_relocations() if x["r_offset"] == v]
            require(slot["r_info_type"] == 6 and
                    elf.get_section_by_name(".dynsym").get_symbol(slot["r_info_sym"]).name == key, "import")
            continue
        if v == 0x63f0a50:
            require(k == 4 and key == "_Unwind_Resume", "unwind")
            jump, = [x for x in elf.get_section_by_name(".rela.plt").iter_relocations() if x["r_offset"] == 0x64ee178]
            require(read(elf, v, 6, ".plt") == b"\xff\x25"+struct.pack("<i", 0x64ee178-v-6)
                    and jump["r_info_type"] == 7 and
                    elf.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == key, "PLT")
            continue
        if v in OLD["GOT"]:
            target, token = OLD["GOT"][v]
            require(k == 9 and token in key and relative[v] == target, "GOT")
            if v == 0x64df480:
                continue
        else:
            target = v
            require(k == 4 and "Hip3Schema" in key and
                    ("U8Deserializer" if i == 91 else "drop_in_place") in key, "direct")
        key = key.removeprefix(".text.")
        o, g, y = defs[key]
        b = g.data()
        f = frames[target]
        t = read(elf, target, f["end"]-target, ".text")
        require(y["st_value"] == 0 and y["st_size"] == len(b), "helper")
        h = dict(source=digest(b), target=digest(t), frame=f, length=len(b))
        if len(b) == len(t):
            rr = [dict(z, symbol=canonical(z["symbol"])) for z, _ in HIGH["fields"](o, g)]
            h.update(comparison=bp.compare(b, t, rr), relocations=rr)
            if h["comparison"]["relocation_qualified"]:
                h["unwind"] = unwind(elf, f, key, o, g)
        print("helper", hex(target), len(b), len(t), h.get("comparison", {}).get("relocation_qualified", "extent mismatch"))
        helpers[hex(target)] = h
    require(not sites and placed == tgt, "placement")
    for j, r in enumerate(rows):
        require(not bp.compare(src, tgt, rows[:j]+rows[j+1:])["relocation_qualified"], "missing field")
        bad = HIGH["flipped"](tgt, r["offset"])
        require(bp.compare(src, bad, rows)["relocation_qualified"] and placed != bad, "redirection")
    for i in (0x16, 0x3f, 0x8d, 0x9e):
        require(not bp.compare(src, HIGH["flipped"](tgt, i), rows)["relocation_qualified"], "fixed")
    twin = read(elf, 0x3b6fdf0, 320, ".text")
    wrong = bp.compare(src, twin, rows)
    require(wrong["non_relocation_difference_offsets"] == list(range(0x90, 0xb4)), "other copy")
    print("placement 320/320, rejected 10 omissions, 10 redirections, 4 fixed mutations and 0x3b6fdf0")
    doc = dict(target_sha256=HIGH["SHA"], records=[record], sites=OLD["SITES"][A], caller=caller.hex(),
               location=location, helpers=helpers, twin=wrong, batch=batch, variant_sha256=digest(variant().encode()))
    return src, json.dumps(doc, sort_keys=True, separators=(",", ":"))+"\n"


if __name__ == "__main__":
    dest = Path(sys.argv[1]).resolve()
    if "--build" in sys.argv:
        build(dest)
    body, text = collect(dest)
    if "--write" in sys.argv:
        (HERE/"bodies.bin").write_bytes(body)
        (HERE/"census.json").write_text(text, encoding="utf-8")
    else:
        require(body == (HERE/"bodies.bin").read_bytes() and text == (HERE/"census.json").read_text(encoding="utf-8"), "report")
