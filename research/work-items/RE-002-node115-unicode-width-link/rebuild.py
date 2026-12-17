"""Rebuild the Unicode width function immediately before the URL interval in node #115."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
LINK = HERE.parent / "RE-002-node115-utf8-want-link/rebuild.py"
if sha256(LINK.read_bytes()).hexdigest() != "352988b099afdc3d3dc19e66dc7ba58f66a030ea6ad034e81f0784f5545640bc":
    raise ValueError("source helper changed")
uw = SimpleNamespace(**runpy.run_path(str(LINK)))
db, digest, require = uw.db, uw.digest, uw.require
LOCK = "5865e4d8b9bdb8995f425d6b4218bb9969ee2e6051ee2eb51da57091eae7d889"
CENSUS = uw.z.INPUTS["vendor-overflow-census"][0]


def compile_source(crate, tmp):
    packages = tomllib.loads(db.checked(db.VENDOR / "build1/Cargo.lock", LOCK).decode())["package"]
    p, = [p for p in packages if p["name"] == "unicode-width" and p["version"] == "0.1.13"]
    db.checked(crate, p["checksum"])
    with tarfile.open(crate) as archive:
        archive.extractall(tmp, filter="data")
    src = tmp / "unicode-width-0.1.13"
    for notice in ("LICENSE-MIT", "COPYRIGHT"):
        require((src / notice).read_bytes() == (HERE / notice).read_bytes(), "upstream license")
    output = tmp / "libunicode_width.rlib"
    subprocess.run(["rustc", "+1.95.0", "--crate-name", "unicode_width", "--crate-type", "lib", "--edition",
                    "2021", "--emit=link", "-Copt-level=3", "-Coverflow-checks=yes", "-Cembed-bitcode=no",
                    "-Cstrip=debuginfo", "--cap-lints", "allow",
                    "--remap-path-prefix="+str(src)+"=/home/ubuntu/hl/code_Mainnet/z_vendor/unicode-width",
                    src / "src/lib.rs", "-o", output], check=True)
    return p["checksum"], *uw.source_object(output)


def rebuild(args, tmp):
    checksum, unit, obj = compile_source(args.crate, tmp)
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    frames = {f["start"]: f for f in db.prior.fde_extents(node)[1] if f["section"] == ".text"}
    elf = ELFFile(io.BytesIO(node))
    ts, rs, ds = [elf.get_section_by_name(n) for n in (".text", ".rodata", ".data.rel.ro")]
    lo, hi = db.bounds(elf, ".got")
    relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    env = SimpleNamespace(text=ts.data(), base=ts["sh_addr"], ro=rs.data(), rb=rs["sh_addr"],
                          relro=ds.data(), rbase=ds["sh_addr"], relative=relative)
    row = json.loads(db.checked(HERE.parent / "RE-002-node115-vendor-overflow-census/census.json", CENSUS))["records"][233]
    start = row["start"]
    section, = [i for i, name in enumerate(obj.names) if name.startswith(".text._ZN13unicode_width9str_width")]
    raw = obj.data(section)
    require(row["crate"] == "unicode-width" and digest(raw) == row["source_body_sha256"] and
            frames[start]["end"] == start+len(raw) == row["end"], "whole census FDE")
    expected = env.text[start-env.base:row["end"]-env.base]
    require(row["target_body_sha256"] == digest(expected), "census target")
    std = json.loads(db.checked(HERE.parent / "RE-002-node115-std-census/census.json", uw.z.CENSUS))["records"]
    limit, = [r for r in std if r["symbol"].endswith("18panic_bounds_check")]
    require(digest(env.text[limit["start"]-env.base:limit["end"]-env.base]) == limit["target_body_sha256"],
            "bounds helper")
    directory = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    core = uw.source_object(directory / "libcore-120cbae4e86ec454.rlib")[1]
    names = {sym for sym, _, i, _ in core.syms if i and "11panic_const" in sym and
             any(sym.endswith("_"+p+"_overflow") for p in ("add", "sub", "mul", "neg", "shl", "shr"))}
    got, helpers = uw.z.panic_slots(elf, names, relative, frames, env.text, env.base, env.ro, env.rb)
    got[limit["symbol"]], = [p for p, q in relative.items() if q == limit["start"] and lo <= p < hi]
    tables, details, fields, positions = [], [], [], []
    live = sorted(j for _, _, (_, _, j, _), _ in obj.relocations(section) if obj.names[j].startswith(".data.rel.ro."))
    choices = [uw.addresses(env, obj, i, 0) for i in live]
    first, = [a for a in choices[0] if a+24 in choices[1]]
    locations = {live[0]: first, live[1]: first+24}
    for pos, kind, (sym, _, j, v), add in obj.relocations(section):
        require(v == 0 and kind in (2, 9), "field type")
        if sym in got:
            require(kind == 9, "helper GOT")
            dest = got[sym]
        elif obj.names[j].startswith(".data.rel.ro."):
            dest = locations[j]
            positions.append(dest)
        elif "9str_width" in obj.names[j]:
            dest, switch = uw.table(env, obj, section, j, start)
        else:
            data = obj.data(j)
            require("9charwidth" in obj.names[j] and env.ro.count(data) == 1 and not list(obj.relocations(j)),
                    "complete unique source table")
            base = dest = env.rb+env.ro.index(data)
            if kind == 9:
                dest, = [p for p, q in relative.items() if q == base and lo <= p < hi]
            tables.append(dict(section=j, bytes=len(data), start=base, sha256=digest(data), location=dest))
        fields.append((pos, dest, add))
        details.append([pos, kind, sym or obj.names[j], dest, add])
    tables.sort(key=lambda t: t["start"])
    require(len(fields) == 10 and len(tables) == 5 and
            all(a["start"]+a["bytes"] == b["start"] for a, b in zip(tables, tables[1:])), "continuous width tables")
    require(len(positions) == 2 and abs(positions[0]-positions[1]) == 24, "neighbouring source locations")
    code = db.prior.apply_pc32(raw, start, fields)
    require(code == expected, "whole raw equality")
    controls = []
    for i, (off, dest, add) in enumerate(fields):
        changed = fields.copy()
        changed[i] = (off, dest+1, add)
        bad = db.prior.apply_pc32(raw, start, changed)
        require(bad != expected, "shifted destination")
        controls.append(dict(offset=off, sha256=digest(bad)))
    build = dict(unit=unit, symbol=obj.names[section][6:], section_index=section, fields=details,
                 control_offset=controls[0]["offset"], control_sha256=controls[0]["sha256"])
    record = dict(id=f"node115-ovf-vendor-{start:x}", start=start, end=row["end"], offset=0,
                  fde=frames[start]["fde"], sha256=digest(code), unlinked_sha256=digest(raw),
                  before_raw_equal_bytes=sum(a == b for a, b in zip(raw, expected)), builds=[build])
    full = uw.z.align_text(tmp, [record], code, start)
    end = start+len(full)
    require(end == 0x5d01f00 and end in frames and env.text[start-env.base:end-env.base] == full, "URL boundary")
    result = dict(target_sha256=db.prior.TARGET, lock_sha256=LOCK, crate_sha256=checksum, core_sha256=uw.z.CORE,
                  census_sha256=CENSUS, std_census_sha256=uw.z.CENSUS, code_sha256=digest(code), code_bytes=len(code),
                  source_placement_fields=["offset", "ELF relocation type", "symbol or section", "destination VA", "addend"],
                  text_layout=dict(start=start, end=end, bytes=len(full), padding=len(full)-len(code), sha256=digest(full)),
                  tables=tables, location_options=choices, switch=switch, overflow_helpers=helpers, controls=controls, records=[record])
    return {"linked-code.bin": code, "linked-text.bin": full,
            "linked-comparison.json": (json.dumps(result, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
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
