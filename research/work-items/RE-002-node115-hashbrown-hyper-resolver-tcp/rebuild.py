"""RE-002 #3929. Check the three connectors and their TCP drop children in one ThinLTO link."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
RESOLVER = HERE.parent / "RE-002-node115-hashbrown-hyper-resolver"
r = SimpleNamespace(**runpy.run_path(str(RESOLVER / "rebuild.py")))
require, digest, compare = r.require, r.digest, r.compare
P01 = r.PATCH.parent
TLS = "d6183ddfa99b85da61a140bea0efc93fdf56ceaa041b37d553518030827f9905"
PARENT_SHA = "f90dd2951ad9d5e6d2e720b5854f7dfb6ef6b6d2847b28b1745bfb59129065b6"
CHILD_SHA = "394c03dfa4baff3d12b69337fb19e4eeee00afe267c2f39999af8ed8f5141e7b"
TIMER = "drop_in_place$LT$core..option..Option$LT$tokio..runtime..Timer"
LIMITS = (20, 52, 96, 107, 136, 176, 179, 210, 246, 257, 295, 375, 389, 468, 533, 801)
PINS = {
    RESOLVER / "probe.rs": "1ad27100dff766b4aeb2ce864011ab9ecba301069b12618f781974922e55773e",
    RESOLVER / "rebuild.py": "9711f0fb306e4d6c84a43fce8aba52a89b32836ed81241b7a21d1e8e8f3d7044",
    P01 / "Cargo.toml": "79904a771de30a3c92d44f8aec0e0437b22425cae9dc7a99e4aead40dfd86cbb",
    P01 / "Cargo.lock": "46f3a0b453e2e1c3cfffc28d50585cb8a8a05bae8252c4e56529fe02e68291c3",
    P01 / "src/lib.rs": "e0d1201ba0a6d48f9e3a4782f674d6fe695682c542f8a704e8d2955f44eb0383",
    P01 / "src/main.rs": "201eace4dd05fea621f0f2f84fd04872842ce79ecefdc3a25598e4b382a908ee",
    r.PATCH: "cef3188dc8d132fdb078c35edbad164887129a3e0455a9b2ba19b5ea849e18c0",
    r.ORDER: "1e99300a6f3c0a97083dafbb03368e8d98f84306e1b4c0c5dac92f124e73a69c",
}


def setup(out, cache):
    out.mkdir(parents=True, exist_ok=False)
    h = out / "harness"
    shutil.copytree(P01, h)
    source, pin = r.prepare(cache / "hyper-0.14.16.crate", out, "late")
    require(pin == "1b5a71db4cb6c82854b098248eb1bbc70753edff4e51b7d3f6d02e476a4375b7", "late URL profile")
    source.rename(h / "hyper-fork")
    archive = cache / "hyper-tls-0.5.0.crate"
    require(digest(archive.read_bytes()) == TLS, "TLS archive")
    with tarfile.open(archive) as tar:
        tar.extractall(out, filter="data")
    (out / "hyper-tls-0.5.0").rename(h / "hyper-tls-fork")
    with (h / "Cargo.toml").open("a") as f:
        f.write("\n[profile.release.package.hl_hf_probe]\ncodegen-units = 12\n")


def objects(folder, prefix):
    units = defaultdict(list)
    for path in sorted(folder.glob(prefix + "*.rcgu.o")):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        elf = ELFFile(BytesIO(raw))
        syms = elf.get_section_by_name(".symtab")
        if syms is None:
            continue
        relas = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
        for symbol in syms.iter_symbols():
            idx = symbol["st_shndx"]
            if not isinstance(idx, int) or symbol["st_info"]["type"] != "STT_FUNC" or (symbol["st_size"] not in LIMITS and
                    "9drop_slow" not in symbol.name and TIMER not in symbol.name):
                continue
            sec = elf.get_section(idx)
            if symbol["st_value"] != 0 or symbol["st_size"] != sec.data_size:
                continue
            fields = []
            table = []
            if idx in relas:
                for t in relas[idx].iter_relocations():
                    ref = syms.get_symbol(t["r_info_sym"])
                    name = ref.name or elf.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                    fields.append(dict(offset=t["r_offset"], kind=t["r_info_type"], width=4,
                                       addend=t["r_addend"], symbol=name))
                    if r.CHILD in symbol.name and t["r_offset"] == 27:
                        section = ref["st_shndx"]
                        require(name == ".rodata." + symbol.name and t["r_info_type"] == 2, "switch table")
                        require(elf.get_section(section).data() == bytes(28), "unlinked table")
                        for e in relas[section].iter_relocations():
                            require(e["r_offset"] == 4 * len(table) and e["r_info_type"] == 2
                                    and syms.get_symbol(e["r_info_sym"])["st_shndx"] == idx, "switch target")
                            table.append(e["r_addend"] - e["r_offset"])
            units[symbol.name].append((sec.data(), fields, path.name, table))
    return units


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def check_switch(image, section, va, start, labels):
    off = va - section["sh_addr"] + section["sh_offset"]
    require(section["sh_addr"] <= va <= section["sh_addr"] + section["sh_size"] - 28, "table range")
    def decode(data):
        return [va + t - start for t in struct.unpack("<7i", data)]
    data = image[off:off+28]
    require(decode(data) == labels and all(decode(flip(data, i)) != labels for i in range(28)), "switch entries")
    return dict(address=hex(va), relative_targets=labels, stored_sha256=digest(data))


def analyze(units, image, sizes, code, profile):
    elf = ELFFile(BytesIO(image))
    rodata = elf.get_section_by_name(".rodata")
    relative = {a: b for a, kind, b in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                if kind == 8}
    parent, = [name for name in units if r.PARENT in name and len(name) < 260]
    p, = units[parent]
    child, = [f["symbol"] for f in p[1] if f["offset"] == 111]
    c, = [unit for unit in units[child] if unit[2] == p[2]]
    require(r.CHILD in child and digest(p[0]) == PARENT_SHA and digest(c[0]) == CHILD_SHA, "same object")
    require(c[3] == [81, 388, 388, 311, 40, 40, 154], "seven labels")
    rows = []
    counts = defaultdict(int)
    timers = []
    for address, name, unit in [(a, parent, p) for a in r.STARTS] + [(a, child, c) for a in r.TCP]:
        raw, fields, _, labels = unit
        target = code(address)
        verdict = compare(raw, target, fields)
        require(not verdict["raw_equal"] and verdict["relocation_qualified"], "unplaced method")
        row = dict(start=hex(address), symbol=r.stable(name), source_sha256=digest(raw), target_sha256=digest(target),
                   comparison=verdict, edges=[])
        masks = set()
        for i, field in enumerate(fields):
            n = field["offset"]
            ref = field["symbol"]
            kind = field["kind"]
            require(field["addend"] == -4 and raw[n:n+4] == bytes(4), "unplaced field")
            require(not compare(raw, target, fields[:i] + fields[i+1:])["relocation_qualified"], "omission")
            masks.update(range(n, n+4))
            va = address + n + 4 + struct.unpack_from("<i", target, n)[0]
            dest = relative[va] if kind == 9 else va
            edge = dict(offset=n, kind=kind, addend=-4, symbol=r.stable(ref), address=hex(va), destination=hex(dest))
            if kind == 2:
                require(labels and n == 27, "rodata reference")
                edge["table"] = check_switch(image, rodata, va, address, labels)
                role = "table"
            elif ref == "_Unwind_Resume":
                require(kind == 4 and va == 0x63F0A50, "PLT")
                role = "unwind"
            elif ref == "_rjem_sdallocx":
                require(kind == 9 and va == 0x64DF4A0 and dest == 0x635DE30, "allocator slot")
                role = "allocator"
            else:
                require(kind in (4, 9) and dest in sizes, "function role")
                choices = [u for u in units[ref] if u[2] == unit[2]] or units[ref]
                candidates = {(digest(b), len(b)) for b, *_ in choices}
                require(len(candidates) == 1, (ref, candidates))
                b, rels, *_ = choices[0]
                edge.update(compiler_sha256=digest(b), compiler_bytes=len(b), target_bytes=sizes[dest])
                if len(b) == sizes[dest]:
                    result = compare(b, code(dest), rels)
                    require(result["relocation_qualified"], (ref, dest, result))
                    edge.update(raw_equal_bytes=result["raw_equal_bytes"], field_count=len(rels))
                    role = "callee"
                else:
                    require(TIMER in ref and (len(b), sizes[dest]) == (210, 136), (ref, dest))
                    role = "timer_extent"
                if TIMER in ref:
                    timers.append((dest, len(b)))
            counts[role] += 1
            row["edges"].append(dict(edge, role=role))
        for i in set(range(len(raw))) - masks:
            require(not compare(flip(raw, i), target, fields)["relocation_qualified"], "literal control")
        rows.append(row)
    require(len(timers) == 6 and {v for v, _ in timers} == {0x15ACD10, 0x174EDB0, 0x2ABC7E0}, "timer cluster")
    print(profile, "raw", sum(x["comparison"]["raw_equal_bytes"] for x in rows), "of 2370", dict(counts))
    print("Rejected 1938 literal flips, 108 omitted fields and 84 table-byte flips")
    return dict(profile=profile, edges=dict(counts), functions=rows)

def schedule(units, code, profile):
    """Retain counterexamples where the two top-level bodies survive an incompatible timer or Arc."""
    parent, = [k for k in units if r.PARENT in k and len(k) < 260]
    p, = units[parent]
    child, = [f["symbol"] for f in p[1] if f["offset"] == 111]
    c, = [unit for unit in units[child] if unit[2] == p[2]]
    require(digest(p[0]) == PARENT_SHA and digest(c[0]) == CHILD_SHA, profile)
    timer, = {f["symbol"] for f in c[1] if f["offset"] in (216, 436)}
    require(TIMER in timer, "timer references")
    report = {}
    for pos, dest in [(75, 0x5CE8DA0), (204, 0x5CE86D0), (216, 0x15ACD10)]:
        ref, = [f["symbol"] for f in c[1] if f["offset"] == pos]
        options = [unit for unit in units[ref] if unit[2] == c[2]] or units[ref]
        require(len({digest(u[0]) for u in options}) == 1, "ambiguous helper")
        data, fields, *_ = options[0]
        entry = dict(compiler_sha256=digest(data), compiler_bytes=len(data), target_bytes=len(code(dest)),
                     symbol=r.stable(ref))
        if len(data) == len(code(dest)):
            result = compare(data, code(dest), fields)
            entry["comparison"] = result
        report[hex(dest)] = entry
    print(profile, "compiler / target lengths",
          [(e["compiler_bytes"], e["target_bytes"]) for e in report.values()])
    return report


def compile_connector(deps, dest):
    dest.mkdir()
    jem, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
    subprocess.run(["rustc", "+1.95.0", "--crate-name", "result_probe", "--edition", "2021",
                    "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "--emit=link",
                    "-Clto=thin", "-Csave-temps", "--out-dir", str(dest), "-L", f"dependency={deps}",
                    "--extern", f"hyper={deps}/libhyper.rlib", "--extern", f"tikv_jemallocator={jem}",
                    str(RESOLVER / "probe.rs")], check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path, help="directory for an offline build or saved objects")
    parser.add_argument("--prepare", type=Path, metavar="ARCHIVES", help="prepare a new directory from local crates")
    parser.add_argument("--controls", nargs=3, type=Path, help="Tokio variant target roots")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    out = args.folder.resolve()
    for path, pin in PINS.items():
        source = path.read_bytes()
        if path == RESOLVER / "rebuild.py":
            source = source.rstrip(b"\n") + b"\n"
        require(digest(source) == pin, path.name + " changed")
    if args.prepare:
        setup(out, args.prepare)
        return
    image = (r.ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == r.TARGET, "wrong target")
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    _, frames, _ = r.fde_extents(image)
    sizes = {f["start"]: f["end"] - f["start"] for f in frames if f["section"] == ".text"}

    def code(a):
        return image[a-bias:a-bias+sizes[a]]

    deps = out / "target/release/deps"
    full = analyze(objects(deps, "hl_hf_probe"), image, sizes, code, "P01")
    with TemporaryDirectory() as tmp:
        dest = Path(tmp) / "objects"
        compile_connector(deps, dest)
        mini = analyze(objects(dest, "result_probe"), image, sizes, code, "connector")
    require(full["functions"] == mini["functions"], "probe drift")
    document = dict(target_sha256=r.TARGET, indirect=r.bindings(image), edges=full["edges"], functions=full["functions"])
    data = json.dumps(document, indent=2, sort_keys=True).encode() + b"\n"
    if args.controls:
        controls = {}
        for n, target in zip((1, 8, 12), args.controls):
            with TemporaryDirectory() as tmp:
                dest = Path(tmp) / "objects"
                compile_connector(target.resolve() / "release/deps", dest)
                controls[str(n)] = schedule(objects(dest, "result_probe"), code, f"Tokio {n}")
        control_data = json.dumps(controls, indent=2, sort_keys=True).encode() + b"\n"
        control_path = HERE / "controls.json"
        if args.write:
            control_path.write_bytes(control_data)
        require(control_path.read_bytes() == control_data, "control drift")
        print(digest(control_data), control_path.name)
    path = HERE / "records.json"
    if args.write:
        path.write_bytes(data)
    require(path.read_bytes() == data, "report drift")
    print(digest(data), path.name)


if __name__ == "__main__":
    main()
