"""Static reconstruction of the node #115 entry, CRT, compiler popcount, PLT and GOT.PLT."""
import argparse
from hashlib import sha256
import io
import json
import lzma
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
DB = PACKET.parent / "RE-002-node115-rocksdb-snappy-source-link/rebuild.py"
AUTH = PACKET.parent / "RE-002-node115-glibc-startup/packages.py"
LINK = "879ff78e48e16b3e28a4a4af1fe17bba9912e01b4b9696e77de6dc11224920bd"
BUILTINS = "c2ab63385e3ed4a2b5e9f2dcb58b84bf77c1365a2afb0da0ff528751359af486"
POP = "45c91108d938afe8-popcountdi2.o"
if sha256(DB.read_bytes()).hexdigest() != LINK:
    raise ValueError("source linker changed")
db = SimpleNamespace(**runpy.run_path(str(DB)))
require, digest = db.require, db.digest
db.checked(AUTH, "900e090d161b4a93f7fdafc4115c5e1e5bcba1a179d4098a13d4d723320b155a")
auth = SimpleNamespace(**runpy.run_path(str(AUTH)))


def extract(package, prefix, names):
    packed = subprocess.check_output(["ar", "p", package, "data.tar.zst"])
    data = subprocess.check_output(["zstd", "-qdc"], input=packed)
    result = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for name in names:
            member = tar.getmember("./usr/lib/" + prefix + "/" + name)
            require(member.isfile(), "regular archive member")
            result[name] = tar.extractfile(member).read()
    return result


def inputs(args, tmp):
    # Authenticate the release, package index and glibc package with the prior signed-release verifier.
    proof, startup = auth.ubuntu(args.cache, "noble", args.keyring, args.fetch)
    directory = args.cache / "noble"
    index = db.checked(directory / "Packages.xz", proof["index_sha256"])
    stanza, = [s for s in lzma.decompress(index).decode().split("\n\n") if s.startswith("Package: libgcc-13-dev\n")]
    fields = dict(line.split(": ", 1) for line in stanza.splitlines() if not line.startswith(" ") and ": " in line)
    require(fields["Architecture"] == "amd64" and fields["Source"] == "gcc-13" and
            fields["Filename"] == "pool/main/g/gcc-13/libgcc-13-dev_13.2.0-23ubuntu4_amd64.deb", "GCC package")
    package = directory / "libgcc-13-dev.deb"
    data = auth.resource(package, fields["Filename"], fields["SHA256"], args.fetch)
    require(len(data) == int(fields["Size"]), "GCC package size")
    gcc = dict(package=fields["Filename"], version=fields["Version"], package_sha256=fields["SHA256"],
               package_bytes=len(data))
    objects = extract(package, "gcc/x86_64-linux-gnu/13", ("crtbeginS.o", "crtendS.o"))
    objects.update(extract(directory / "libc6-dev.deb", "x86_64-linux-gnu", ("crti.o", "crtn.o", "libc_nonshared.a")))
    objects["Scrt1.o"] = startup["Scrt1.o"]
    archive = objects.pop("libc_nonshared.a")
    for unit, obj in db.members(archive):
        if unit in ("atexit.oS", "pthread_atfork.oS"):
            objects[unit] = obj.raw
    directory = subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip()
    library = Path(directory) / "libcompiler_builtins-27cfc16bdf3bb694.rlib"
    db.checked(library, BUILTINS)
    objects[POP] = subprocess.check_output(["ar", "p", library, POP])
    for name, data in objects.items():
        (tmp / name).write_bytes(data)
    report = dict(noble=proof, gcc=gcc, nonshared_sha256=digest(archive), builtins_sha256=BUILTINS,
                  object_sha256={name: digest(data) for name, data in sorted(objects.items())})
    # crtn.o contains only the two fixed epilogues, with no symbols or relocation sections.
    epilogue = ELFFile(io.BytesIO(objects.pop("crtn.o")))
    require(all(s["sh_type"] not in ("SHT_RELA", "SHT_REL", "SHT_SYMTAB") for s in epilogue.iter_sections()),
            "plain crtn epilogues")
    result = {name: db.Object(data) for name, data in objects.items()}
    result["crtn.o"] = SimpleNamespace(byname={s.name: i for i, s in enumerate(epilogue.iter_sections())},
                                       data=lambda i: epilogue.get_section(i).data(), relocations=lambda i: [])
    return result, report


def main_anchor(tmp, frames, text, base):
    # Resolve the entry's main argument by a standalone Rust shim independent of the entry instruction.
    (tmp / "stub.rs").write_text("fn main() {}\n", encoding="utf-8")
    subprocess.run(["rustc", "+1.95.0", "--crate-name", "probe", "--emit=obj", "--edition=2021",
                    "-Copt-level=3", "-Cpanic=abort", "stub.rs", "-o", "stub.o"], cwd=tmp, check=True)
    obj = db.Object((tmp / "stub.o").read_bytes())
    index = obj.byname[".text.main"]
    data = obj.data(index)
    excluded = [(off, kind) for off, kind, _, _ in obj.relocations(index)]
    require([kind for _, kind in excluded] == [2, 2, 9], "Rust main layout")
    skip = {b for off, _ in excluded for b in range(off, off+4)}
    va, = [v for v, f in frames.items() if f["end"] - v == len(data) and
           all(data[i] == text[v-base+i] for i in range(len(data)) if i not in skip)]
    return dict(start=va, fde=frames[va]["fde"], bytes=len(data), source_sha256=digest(data),
                placement_only_excluded_fields=excluded, fixed_positions=len(data)-len(skip))


def jumps(elf):
    symbols = elf.get_section_by_name(".dynsym")
    records = []
    for r in elf.get_section_by_name(".rela.plt").iter_relocations():
        require(r["r_info_type"] == 7 and r["r_addend"] == 0, "JUMP_SLOT entry")
        name = symbols.get_symbol(r["r_info_sym"]).name
        require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name), "assembly symbol spelling")
        records.append([name, r["r_offset"]])
    return records


def dynamic_slots(elf):
    symbols = elf.get_section_by_name(".dynsym")
    got, relative = {}, {}
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 6:
            got[symbols.get_symbol(r["r_info_sym"]).name] = r["r_offset"]
        elif r["r_info_type"] == 8:
            relative[r["r_offset"]] = r["r_addend"]
    return got, relative


def plt_probe(elf, tmp, linker):
    # The import names and order come from dynamic relocations. All instruction bytes are emitted by LLD.
    imports = jumps(elf)
    names = [n for n, _ in imports]
    require(len(names) == len(set(names)) == 278, "import count")
    asm = {"provider": "".join(f".globl {n}\n.type {n}, @function\n{n}: ret\n" for n in names),
           "caller": ".globl _start\n_start:\n" + "".join(f"call {n}@PLT\n" for n in names)}
    for tag, source in asm.items():
        subprocess.run(["as", "--64", "-o", tag+".o"], cwd=tmp, input=source, text=True, check=True)
    subprocess.run([*linker, "-shared", "provider.o", "-o", "provider.so"], cwd=tmp, check=True)
    positions = {name: db.bounds(elf, name)[0] for name in (".dynamic", ".got.plt", ".plt")}

    def build(shift):
        params = ["--section-start=" + k + "=" + hex(v + (shift if k == ".plt" else 0))
                  for k, v in positions.items()]
        subprocess.run([*linker, "-pie", *params, "caller.o", "provider.so", "-o", "pltlink"], cwd=tmp, check=True)
        return ELFFile(io.BytesIO((tmp / "pltlink").read_bytes()))

    linked, wrong = build(0), build(16)
    require(jumps(linked) == imports, "all reconstructed jump slots in order")
    sections = {}
    evidence = dict(addresses=positions, shifted_plt=16, sections={}, slots=[])
    for name in (".plt", ".got.plt"):
        candidate = linked.get_section_by_name(name).data()
        negative = wrong.get_section_by_name(name).data()
        target = elf.get_section_by_name(name).data()
        require(candidate == target and negative != target, "whole section or shifted control " + name)
        sections[name] = candidate
        evidence["sections"][name] = dict(bytes=len(candidate), sha256=digest(candidate),
                                          shifted_sha256=digest(negative),
                                          shifted_mismatches=sum(x != y for x, y in zip(negative, target, strict=True)))
    stubs = {}
    for i, (name, slot) in enumerate(imports):
        start = 16 * (i + 1)
        require(slot == positions[".got.plt"] + 24 + 8*i, "GOT.PLT slot geometry")
        stubs[name] = positions[".plt"] + start
        evidence["slots"].append(dict(symbol=name, stub=stubs[name], slot=slot,
                                      sha256=digest(sections[".plt"][start:start+16])))
    return sections, stubs, evidence


def layout(tmp, linker):
    order = ["Scrt1.o", "crti.o", "crtbeginS.o", POP, "atexit.oS", "pthread_atfork.oS", "crtendS.o", "crtn.o"]
    subprocess.run([*linker, "-pie", "-e", "_start", "--unresolved-symbols=ignore-all", *order,
                    "provider.so", "-o", "crtlink"], cwd=tmp, check=True)
    data = (tmp / "crtlink").read_bytes()
    probe = ELFFile(io.BytesIO(data))
    symbols = {s.name: s["st_value"] for s in probe.get_section_by_name(".symtab").iter_symbols()}
    prefix = probe.get_section_by_name(".text")
    limit = probe.get_section_by_name(".plt")["sh_offset"]
    area = bytearray(data[prefix["sh_offset"]:limit])
    split = symbols["__popcountdi2"] - prefix["sh_addr"]
    return probe, symbols, split, area


def rebuild(args, tmp):
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    elf = ELFFile(io.BytesIO(node))
    frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    text = elf.get_section_by_name(".text").data()
    base, end = db.bounds(elf, ".text")
    require(base == elf.header["e_entry"], "ELF entry point")
    objects, proof = inputs(args, tmp)
    shim = main_anchor(tmp, frames, text, base)
    directory = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    linker = [Path(directory) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld", "-flavor", "gnu"]
    regenerated, stubs, plt_report = plt_probe(elf, tmp, linker)
    got, relative = dynamic_slots(elf)
    handle, = [p for p, v in relative.items() if p == v]
    tmc = db.bounds(elf, ".tm_clone_table")
    names = {"main": shim["start"], "__dso_handle": handle, ".tm_clone_table": tmc[0],
             "__TMC_END__": tmc[1], ".bss": db.bounds(elf, ".bss")[0]}
    probe, symbols, split, area = layout(tmp, linker)
    local = db.bounds(probe, ".text")[0]
    pop = objects[POP]
    index = pop.byname[".text.__popcountdi2"]
    body = pop.data(index)
    require(not pop.relocations(index) and text.count(body) == 1, "unique compiler popcount")
    tail_start = base + text.index(body)
    require(symbols["_start"] == local and tail_start + db.bounds(probe, ".text")[1] - local - split == end,
            "entry and tail probe geometry")
    require(min(v for v in frames if v > base) == base + split, "end of CRT prefix")
    tags = {t.entry.d_tag: t.entry.d_val for t in elf.get_section_by_name(".dynamic").iter_tags()}
    for section, key in ((".init", "DT_INIT"), (".fini", "DT_FINI")):
        require(tags[key] == db.bounds(elf, section)[0], "scalar dynamic entry")
    records = []

    def place(symbol, sources, placement, fde):
        offset = placement - local
        va = base + offset if offset < split else tail_start + offset - split
        raw, fields, details = bytearray(), [], []
        for unit, section in sources:
            obj = objects[unit]
            index = obj.byname[section]
            for off, kind, (name, _, owner, value), addend in obj.relocations(index):
                require(value == 0 and kind in (2, 4, 9, 41, 42), "CRT relocation form")
                key = name or obj.names[owner]
                dest = names[key] if kind == 2 or key == "main" else stubs[key] if kind == 4 else got[key]
                fields.append((len(raw)+off, dest, addend))
                details.append(dict(offset=len(raw)+off, kind=kind, symbol=key, destination=dest, addend=addend))
            raw.extend(obj.data(index))
        code = bytearray(raw)
        for field in details:
            if field["symbol"] == "main":
                off = field["offset"]
                require(field["kind"] == 42 and code[off-3:off] == b"\x48\x8b\x3d", "relaxable MOV")
                code[off-2] = 0x8d
        candidate = db.prior.apply_pc32(code, va, fields)
        if fde:
            require(frames[va]["end"] == va + len(candidate), "complete CRT FDE")
        negative = bytearray(candidate)
        if fields:
            off, dest, addend = fields[0]
            struct.pack_into("<i", negative, off, dest + 1 + addend - va - off)
        else:
            negative[0] ^= 1
        target = node[va-base+file_base:va-base+file_base+len(candidate)]
        require(candidate == target and negative != target, "raw CRT comparison " + symbol)
        for field in details:
            pos = field["offset"]
            field["sha256"] = digest(candidate[pos:pos+4])
        area[offset:offset+len(candidate)] = candidate
        records.append(dict(symbol=symbol, sources=sources, start=va, end=va+len(candidate),
                            fde=frames[va]["fde"] if fde else None, sha256=digest(candidate),
                            unlinked_sha256=digest(raw), before_raw_equal_bytes=sum(x == y for x, y in zip(raw, target)),
                            control_sha256=digest(negative), fields=details))
        return va

    file_base = elf.get_section_by_name(".text")["sh_offset"]
    place("_start", [("Scrt1.o", ".text")], symbols["_start"], True)
    begin = place("crtbeginS", [("crtbeginS.o", ".text")], symbols["deregister_tm_clones"], False)
    for section, slot in ((".fini_array", 0), (".init_array", 1)):
        obj = objects["crtbeginS.o"]
        field, = obj.relocations(obj.byname[section])
        off, kind, (_, _, owner, value), addend = field
        require(off == value == 0 and kind == 1 and obj.names[owner] == ".text" and
                relative[db.bounds(elf, section)[0] + 8*slot] == begin + addend, "CRT array anchor")
    place("__popcountdi2", [(POP, ".text.__popcountdi2")], symbols["__popcountdi2"], False)
    for name in ("atexit", "pthread_atfork"):
        place(name, [(name+".oS", ".text")], symbols[name], True)
    for section in (".init", ".fini"):
        va = place("_" + section[1:], [("crti.o", section), ("crtn.o", section)],
                   db.bounds(probe, section)[0], False)
        require((va, records[-1]["end"]) == db.bounds(elf, section), "complete scalar CRT section")

    prefix = area[:split]
    tail = area[split:] + regenerated[".plt"]
    require(tail_start + len(tail) == db.bounds(elf, ".plt")[1], "tail reaches PLT end")
    images = [("entry", base, prefix), ("tail", tail_start, tail),
              ("got_plt", db.bounds(elf, ".got.plt")[0], regenerated[".got.plt"])]
    regions, output = [], bytearray()
    for key, va, data in images:
        offset = elf.get_section_by_name(".got.plt")["sh_offset"] if key == "got_plt" else file_base + va-base
        target = node[offset:offset+len(data)]
        require(target == data, "raw image region " + key)
        regions.append(dict(region=key, start=va, end=va+len(data), offset=len(output), bytes=len(data),
                            sha256=digest(data)))
        output.extend(data)
    result = dict(target_sha256=db.prior.TARGET, provenance=proof, main_placement=shim, records=records,
                  linkage=plt_report, regions=regions, concatenated_sha256=digest(output))
    return (json.dumps(result, indent=2) + "\n").encode(), output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--keyring", required=True, type=Path)
    parser.add_argument("--fetch", action="store_true", help="fetch signed packages into a local cache")
    parser.add_argument("--output", type=Path, help="write fresh comparison instead of verifying")
    parser.add_argument("--output-code", type=Path, help="optional local reconstruction of the three measured regions")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        evidence, code = rebuild(args, Path(tmp))
    if args.output:
        args.output.write_bytes(evidence)
    else:
        require(evidence == (PACKET / "comparison.json").read_bytes(), "different evidence")
    if args.output_code:
        args.output_code.write_bytes(code)
    for area in json.loads(evidence)["regions"]:
        print(area["region"], area["bytes"], area["sha256"])
    print(len(code), "equal bytes across three disjoint regions,", digest(code))
    print(digest(evidence), "comparison.json")


if __name__ == "__main__":
    main()
