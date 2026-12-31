"""Link the UTF-8 fallback and want polling function that immediately precede zmij in node #115."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ZMIJ = PACKET.parent / "RE-002-node115-zmij-source-link/rebuild.py"
ZMIJ_HASH = "ee5cf808484e47c61c5ddc3599794090bec4249eb43a9694f58acac9a5e58b03"
if sha256(ZMIJ.read_bytes()).hexdigest() != ZMIJ_HASH:
    raise ValueError("source linker changed")
z = SimpleNamespace(**runpy.run_path(str(ZMIJ)))
db, digest, require = z.db, z.digest, z.require
LOCK = "a45506ff0a0a5fb777b1648e1d4899ec1292532e4bff2f8ff8d0560f91238791"
ALLOC = "74b8a1e7acb9cb7e505d2a212fab58be7691f138349ca5914c875b6efb843368"
DISPLAY = "_RNvXsi_NtNtNtCsgEmfK2I1SDS_4core3fmt3num3impjNtB9_7Display3fmt"


def compile_sources(cache, tmp):
    path = db.VENDOR / "reth-workspace-v2.4.1/Cargo.lock"
    packages = tomllib.loads(db.checked(path, LOCK).decode())["package"]
    versions = {"try-lock": ("0.2.5", "2015"), "want": ("0.3.1", "2018"), "utf8_iter": ("1.0.4", "2021")}
    result, report = {}, {}
    for name, (version, edition) in versions.items():
        item, = [p for p in packages if p["name"] == name and p["version"] == version]
        folder = tmp / (name+"-"+version)
        crate = cache / (folder.name+".crate")
        db.checked(crate, item["checksum"])
        with tarfile.open(crate) as tar:
            tar.extractall(tmp, filter="data")
        notice = folder / ("LICENSE-MIT" if name == "utf8_iter" else "LICENSE")
        require(notice.read_bytes() == (PACKET / (name.upper().replace("_", "-")+"-LICENSE")).read_bytes(),
                "upstream terms")
        libname = name.replace("-", "_")
        opts = ["--extern", "try_lock="+str(tmp / "libtry_lock.rlib")] if name == "want" else []
        output = tmp / ("lib"+libname+".rlib")
        subprocess.run(["rustc", "+1.95.0", "--crate-type", "lib", "--emit=link", "--edition", edition,
                        "--crate-name", libname, "-Copt-level=3", "-Coverflow-checks=yes", "-Cembed-bitcode=no",
                        "-Cstrip=debuginfo", "--cap-lints", "allow", *opts,
                        "--remap-path-prefix=" + str(folder) + "=/home/ubuntu/hl/code_Mainnet/z_vendor/" + name,
                        folder / "src/lib.rs", "-o", output], check=True)
        result[name] = source_object(output)
        report[name] = dict(version=version, sha256=item["checksum"])
    return result, report


def source_object(archive):
    unit, = [u for u in subprocess.check_output(["ar", "t", archive], text=True).splitlines() if u.endswith(".o")]
    return unit, db.Object(subprocess.check_output(["ar", "p", archive, unit]))


def addresses(env, obj, section_index, value):
    data = obj.data(section_index)
    if obj.names[section_index].startswith(".data.rel.ro."):
        empty, size, _, _ = struct.unpack("<QQII", data)
        (pos, kind, (_, _, owner, base), addend), = obj.relocations(section_index)
        require(value == pos == empty == 0 and kind == 1, "location record")
        path = obj.data(owner)[base+addend:base+addend+size]
        require(env.ro.count(path) == 1, "source filename")
        filename = env.rb + env.ro.index(path)
        candidates = [p for p, dest in env.relative.items() if dest == filename and p >= env.rbase and
                      env.relro[p-env.rbase:p-env.rbase+len(data)] == data]
    else:
        message = data[value:data.index(0, value)+1]
        candidates, p = [], -1
        while (p := env.ro.find(message, p+1)) >= 0:
            candidates.append(env.rb+p)
    return candidates


def helpers(env):
    directory = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    lib = directory / "libcore-120cbae4e86ec454.rlib"
    db.checked(lib, z.CORE)
    _, core = source_object(lib)
    lib = directory / "liballoc-6e6df4ffe0af4d15.rlib"
    db.checked(lib, ALLOC)
    _, alloc = source_object(lib)
    census = json.loads(db.checked(PACKET.parent / "RE-002-node115-std-census/census.json", z.CENSUS))["records"]
    display_index, = [idx for name, _, idx, _ in core.syms if name == DISPLAY]
    aliases = {name for name, _, idx, _ in core.syms if idx == display_index}
    display, = [r for r in census if r["symbol"] in aliases]
    panic, = [r for r in census if r["symbol"].endswith("9panic_fmt")]
    require(display["source_body_sha256"] == digest(core.data(display_index)), "usize display alias")
    for row in (display, panic):
        require(digest(env.text[row["start"]-env.base:row["end"]-env.base]) == row["target_body_sha256"],
                "core witness target")

    def slots(row):
        return [p for p, v in env.relative.items() if v == row["start"] and env.lo <= p < env.hi]

    panic_slot, = slots(panic)
    both = sorted(slots(display))
    require(len(both) == 2, "two equivalent Display GOT slots")
    i, = [idx for name, _, idx, _ in alloc.syms if name.endswith("11swap_remove13assert_failed")]
    data = alloc.data(i)
    choices = []
    for off, kind, (symbol, _, j, value), a in alloc.relocations(i):
        if j:
            require(kind == 2, "assertion source data")
            sites = addresses(env, alloc, j, value)
        else:
            require(kind == 9 and symbol in (DISPLAY, panic["symbol"]), "assertion helper GOT")
            sites = both if symbol == DISPLAY else [panic_slot]
        choices.append([(off, p, a) for p in sites])
    import itertools
    matches = []
    for fields in itertools.product(*choices):
        for va, frame in env.frames.items():
            if frame["end"] - va != len(data):
                continue
            code = db.prior.apply_pc32(data, va, fields)
            if code == env.text[va-env.base:frame["end"]-env.base]:
                matches.append((va, fields, code))
    (va, fields, code), = matches
    display_slot, = [p for _, p, _ in fields if p in both]
    wrong, = [p for p in both if p != display_slot]
    witness = dict(start=va, bytes=len(code), sha256=digest(code), fields=fields,
                   display_callee=display["start"], display_slot=display_slot, rejected_slot=wrong,
                   panic_fmt=panic["start"], panic_slot=panic_slot)
    return {DISPLAY: display_slot, panic["symbol"]: panic_slot}, witness


def table(env, obj, code_section, table_index, start):
    data = obj.data(table_index)
    fields = []
    for pos, kind, (_, _, owner, value), addend in obj.relocations(table_index):
        require(kind == 2 and owner == code_section, "switch edge")
        fields.append((pos, start + value, addend))
    require(len(fields)*4 == len(data) and fields[0][0] == 0, "switch table coverage")
    first = fields[0][1] + fields[0][2]
    sites = [env.rb+4*n for n, (value,) in enumerate(struct.iter_unpack("<i", env.ro))
             if 4*n+env.rb+value == first and
             db.prior.apply_pc32(data, env.rb+4*n, fields) == env.ro[4*n:4*n+len(data)]]
    dest, = sites
    return dest, dict(start=dest, cells=len(fields), sha256=digest(db.prior.apply_pc32(data, dest, fields)))


def rebuild(args, tmp):
    sources, packages = compile_sources(args.cache, tmp)
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    elf = ELFFile(io.BytesIO(node))
    ts, rs, ds = [elf.get_section_by_name(n) for n in (".text", ".rodata", ".data.rel.ro")]
    _, _, relative = db.prior.imports(elf)
    lo, hi = db.bounds(elf, ".got")
    env = SimpleNamespace(text=ts.data(), base=ts["sh_addr"], ro=rs.data(), rb=rs["sh_addr"],
                          relro=ds.data(), rbase=ds["sh_addr"], relative=relative, lo=lo, hi=hi, frames=frames)
    got, witness = helpers(env)
    dynsym = elf.get_section_by_name(".dynsym")
    jump_slots = [dynsym.get_symbol(r["r_info_sym"]).name for r in elf.get_section_by_name(".rela.plt").iter_relocations()]
    unwind = db.bounds(elf, ".plt")[0]+16*(1+jump_slots.index("_Unwind_Resume"))
    vendor = json.loads(db.checked(db.VENDOR / "census.json", db.prior.CENSUSES["vendor-census"]))["records"]
    row, = [r for r in vendor if r["crate"] == "want"]
    want = row["start"]
    prior_start = max(v for v in frames if v < want)
    rows = [(prior_start, "utf8_iter", "9Utf8Chars13next_fallback", f"node115-utf8-iter-{prior_start:x}"),
            (want, "want", "5Giver9poll_want", f"node115-vendor-{want:x}")]
    records, image, controls = [], bytearray(), {}
    for start, name, part, identifier in rows:
        unit, obj = sources[name]
        i, = [i for i, k in enumerate(obj.names) if k.startswith(".text.") and part in k]
        raw = obj.data(i)
        require(start + len(raw) == frames[start]["end"] and obj.sec[i][8] == 16, "complete source and target")
        target = env.text[start-env.base:start-env.base+len(raw)]
        fields, details = [], []
        for pos, kind, (symbol, _, j, value), addend in obj.relocations(i):
            if kind == 9:
                dest = got[symbol]
            elif kind == 4:
                require(symbol == "_Unwind_Resume", "external unwind")
                dest = unwind
            elif kind == 2 and obj.names[j].startswith(".rodata._ZN"):
                dest, switch = table(env, obj, i, j, start)
            else:
                require(kind == 2 and j, "source data field")
                dest, = addresses(env, obj, j, value)
            fields.append((pos, dest, addend))
            details.append([pos, kind, symbol or obj.names[j], dest, addend])
        linked = db.prior.apply_pc32(raw, start, fields)
        require(linked == target, "raw match " + name)
        if name == "want":
            require(digest(raw) == row["source_body_sha256"] and digest(target) == row["target_body_sha256"],
                    "prior census body hashes")
            bad = [(p, witness["rejected_slot"] if d == got[DISPLAY] else d, a) for p, d, a in fields]
            other = db.prior.apply_pc32(raw, start, bad)
            label = "other_display_slot"
        else:
            j, = [j for j, k in enumerate(obj.names) if k.startswith(".text.") and "ErrorReportingUtf8Chars13next_fallback" in k]
            require(len(obj.data(j)) == len(raw), "same-size alternative")
            other = db.prior.apply_pc32(obj.data(j), start, fields)
            label = "error_reporting_body_at_same_table"
        require(other != linked, "alternative failed to distinguish")
        controls[label] = dict(sha256=digest(other), mismatches=sum(x != y for x, y in zip(other, target)))
        p, dest, addend = fields[0]
        wrong = db.prior.apply_pc32(raw, start, [(p, dest+1, addend), *fields[1:]])
        require(wrong != target, "incorrect table accepted")
        build = dict(unit=unit, symbol=obj.names[i][6:], section_index=i, fields=details, switch=switch,
                     control_offset=p, control_sha256=digest(wrong))
        records.append(dict(id=identifier, start=start, end=start+len(raw), offset=len(image), fde=frames[start]["fde"],
                            sha256=digest(linked), unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(x == y for x, y in zip(raw, target)), builds=[build]))
        image.extend(linked)
    full = z.align_text(tmp, records, image, prior_start)
    end = prior_start+len(full)
    require(end == 0x5d0e0a0 and full == env.text[prior_start-env.base:end-env.base], "full interval through zmij")
    result = dict(target_sha256=db.prior.TARGET, lock_sha256=LOCK, crates=packages, alloc_sha256=ALLOC,
                  core_sha256=z.CORE, source_placement_fields=["offset", "ELF relocation type", "symbol or section",
                                                             "destination VA", "addend"],
                  display_witness=witness, controls=controls, code_bytes=len(image), code_sha256=digest(image),
                  text_layout=dict(start=prior_start, end=end, bytes=len(full), padding=len(full)-len(image),
                                   sha256=digest(full)), records=records)
    return {"linked-code.bin": image, "linked-comparison.json": (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "different " + name)
        print(digest(data), name)


if __name__ == "__main__":
    main()
