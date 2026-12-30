"""Link the complete Zstandard text interval from the twenty RocksDB source bindings."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SOURCE = PACKET.parent / "RE-002-node115-zstd-source-link"
TAIL = PACKET.parent / "RE-002-node115-zstd-tail-link"
RDB = PACKET.parent / "RE-002-node115-rocksdb-snappy-source-link"
RDB_TAIL = PACKET.parent / "RE-002-node115-rocksdb-snappy-text-tail"
ARCHIVE = "f6cd47bcac27b3d0833ce7e07ad65aad29ce7a274d8ab8d94f9f1aee91736b29"


def checked(path, expected):
    data = path.read_bytes()
    if sha256(data).hexdigest() != expected:
        raise ValueError("input changed " + str(path.name))
    return data


checked(SOURCE / "rebuild.py", "0d06b22022a5b3fd31fd5d530df41d8a18f8584304d8cf4d98839fb0c457ac58")
z = SimpleNamespace(**runpy.run_path(str(SOURCE / "rebuild.py")))
require, digest = z.require, z.digest


def read_report(folder, expected):
    return json.loads(checked(folder / "linked-comparison.json", expected))


def live_sections(archive, roots, tmp, cursor):
    checked(archive, ARCHIVE)
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    linker = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    binary = tmp / "probe"
    layout = tmp / "probe.map"
    subprocess.run([linker, "-flavor", "gnu", "-pie", "-e", roots[0], "--gc-sections",
                    "--unresolved-symbols=ignore-all", *["-u" + name for name in roots], archive,
                    "-Map=" + str(layout), "-o", binary], check=True)
    section = ELFFile(io.BytesIO(binary.read_bytes())).get_section_by_name(".text")
    raw, last = section.data(), section["sh_addr"]
    gap_bytes = set()
    placed, objects = {}, {}
    for line in layout.read_text(encoding="utf-8").splitlines():
        if ":(.text" not in line:
            continue
        addr, _, size, alignment, source = line.split(None, 4)
        member, name = re.search(r"\.a\(([^)]+)\):\((\.text.*)\)$", source).groups()
        unit = member.split("-", 1)[1]
        if unit not in objects:
            objects[unit] = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", archive, member])))
        sec = objects[unit].get_section_by_name(name)
        require(sec["sh_size"] == int(size, 16) and sec["sh_addralign"] == int(alignment),
                "input-section layout")
        gap_bytes.update(raw[last - section["sh_addr"]:int(addr, 16) - section["sh_addr"]])
        last = int(addr, 16) + sec["sh_size"]
        cursor = z.align(cursor, sec["sh_addralign"])
        placed[unit, name] = cursor
        cursor += sec["sh_size"]
    require(len(placed) == 486 and len(gap_bytes) == 1, "expected 485 C sections plus assembly")
    public = {}
    for unit, obj in objects.items():
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            idx = sym["st_shndx"]
            if not isinstance(idx, int) or sym["st_info"]["bind"] != "STB_GLOBAL":
                continue
            key = unit, obj.get_section(idx).name
            if key in placed:
                public[sym.name] = placed[key] + sym["st_value"]
    return placed, objects, public, bytes(gap_bytes)


def rebuild(archive, tmp):
    inputs = read_report(RDB, "86a31e3bec91a69b8e58786cd9fc05d42eea1e2009b1f65f617417a417b8b45e")
    before = read_report(RDB_TAIL, "e5512774f5390273db6446ec9878f51a1933de71363f69be712caece5bbfbd83")
    tail = read_report(TAIL, "26587ad9fcbb9127c45ceb575f7c0f01b3edb8960d6df8b69bd3c61c8c56661e")
    roots = sorted(name for name in inputs["external_targets"] if name.startswith(("ZSTD_", "ZDICT_")))
    require(len(roots) == 20, "RocksDB static edges")
    previous = before["whole_text"]
    placed, objects, public, pad = live_sections(archive, roots, tmp, previous["end"])
    require(all(public[name] == inputs["external_targets"][name] for name in roots), "RocksDB bindings")
    node = checked(z.ROOT / "artifacts/node/115/hl-node", z.TARGET)
    elf = ELFFile(io.BytesIO(node))
    ts, rs = elf.get_section_by_name(".text"), elf.get_section_by_name(".rodata")
    text, base, ro, rb = ts.data(), ts["sh_addr"], rs.data(), rs["sh_addr"]
    require(digest(text[previous["start"]-base:previous["end"]-base]) == previous["sha256"],
            "preceding text interval")
    frames = {r["start"]: r for r in z.fde_extents(node)[1] if r["section"] == ".text"}
    data, _, _, pools, _ = z.read_only_run(objects, placed, ro, rb)
    plt, got, relative = z.imports(elf)
    data.update(z.pointer_tables(elf, objects, placed, public, relative)[0])
    data.update({(r["unit"], r["section"]): r["va"] for r in tail["bss"]})
    strings = {bytes.fromhex(r["hex"]): r["va"] for r in tail["strings"]["fragments"]}
    require(all(ro[va-rb:va-rb+len(s)] == s for s, va in strings.items()), "string contents")
    rows = z.read_censuses()
    start = min(placed.values())
    whole, image, records = bytearray(), bytearray(), []
    padding, assembly = 0, None
    for (unit, name), va in placed.items():
        obj = objects[unit]
        raw = obj.get_section_by_name(name).data()
        fields, operands = [], []
        code = bytearray(raw)
        for off, kind, symbol, owner, value, addend in z.relocations(obj, name):
            dest = z.resolve_field(unit, obj, symbol, owner, value, kind, placed, public, data, pools,
                                   ro, rb, plt, got)
            if dest is None:
                sec = obj.get_section_by_name(owner)
                require(sec["sh_flags"] & 32, "unresolved non-string")
                content = sec.data()
                dest = strings[content[value:content.index(0, value) + 1]]
            if kind == 42 and symbol in public:
                require(code[off-2] == 0x8b, "expected GOTPCRELX MOV")
                code[off-2] = 0x8d
            fields.append([off, kind, symbol or owner, dest, addend])
            operands.append((off, dest, addend))
        rebuilt = z.apply_pc32(code, va, operands)
        target = text[va-base:va-base+len(raw)]
        require(rebuilt == target, "source comparison " + hex(va))
        gap = va - start - len(whole)
        require(gap >= 0, "overlap")
        padding += gap
        whole.extend(pad * gap)
        whole.extend(rebuilt)
        if name == ".text":
            require(unit == "huf_decompress_amd64.o" and not fields, "assembly helper")
            assembly = dict(start=va, bytes=len(raw), sha256=digest(raw))
            continue
        require(frames[va]["end"] == va + len(raw), "complete C FDE")
        if va in rows:
            require(digest(raw) == rows[va]["source_body_sha256"], "previous census source")
            continue
        if fields:
            off, dest, addend = operands[0]
            control = z.apply_pc32(code, va, [(off, dest + 1, addend), *operands[1:]])
        else:
            control = bytes([raw[0] ^ 1]) + raw[1:]
        require(control != target, "wrong binding or corrupted instruction accepted")
        build = dict(unit=unit, symbol=name[6:], fields=fields, control_sha256=digest(control))
        records.append(dict(id=f"node115-zstd-link-{va:x}", start=va, end=va+len(raw), offset=len(image),
                            fde=frames[va]["fde"], sha256=digest(rebuilt), unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(x == y for x, y in zip(raw, target)), builds=[build]))
        image.extend(rebuilt)
    end = start + len(whole)
    require(len(records) == 45 and sum(start <= v < end for v in frames) == 485 and assembly,
            "complete interval scope")
    require(whole == text[start-base:end-base] and whole != text[start-base+1:end-base+1],
            "source interval and shifted comparison")
    facts = dict(target_sha256=z.TARGET, archive_sha256=ARCHIVE, roots=roots, code_bytes=len(image),
                 code_sha256=digest(image), whole_text=dict(start=start, end=end, bytes=len(whole),
                 fdes=485, assembly=assembly, gap_byte=pad.hex(), padding_bytes=padding, sha256=digest(whole)),
                 records=records, unresolved=[])
    print(len(records), "new FDEs,", len(image), "new bytes,", len(whole), "contiguous bytes")
    print(digest(whole), "complete Zstandard interval")
    return {"linked-code.bin": bytes(image),
            "linked-comparison.json": (json.dumps(facts, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zstd-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args.zstd_dir.resolve() / "libzstd.a", Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            args.output_dir.mkdir(exist_ok=True, parents=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay changed " + name)
        print(digest(data), name)


if __name__ == "__main__":
    main()
