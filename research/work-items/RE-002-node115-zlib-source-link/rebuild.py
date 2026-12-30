"""Rebuild the libz-sys 1.1.22 text span and its Huffman, CRC and jump tables."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ZSTD = HERE.with_name("RE-002-node115-zstd-source-link")
RDB = HERE.with_name("RE-002-node115-rocksdb-snappy-source-link")
shared = runpy.run_path(str(ZSTD / "rebuild.py"))
shortest = runpy.run_path(str(RDB / "rebuild.py"))["shortest"]
require, digest = shared["require"], shared["digest"]
BASE = 0x6300c10
LIB = "f0e5c97539d8776688bdd5a76ce94343d039145320c9c27cff0299cd3befbf8a"
ROOTS = "deflateInit2_ deflate deflateBound deflateEnd deflateSetDictionary inflate inflateEnd inflateInit2_ inflateSetDictionary inflateReset".split()


def link(tmp, path):
    require(digest(path.read_bytes()) == LIB, "libz-sys 1.1.22 build")
    sysroot = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip())
    lld = sysroot / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    flags = ["-flavor", "gnu", "--gc-sections", "--emit-relocs", "--unresolved-symbols=ignore-all",
             "-e", ROOTS[0], *["-u"+n for n in ROOTS[1:]], "--Map=probe.map", "-Ttext="+hex(BASE), "-o", "probe"]
    (tmp/"libz.a").write_bytes(path.read_bytes())
    subprocess.run([lld, *flags, "libz.a"], cwd=tmp, check=True)
    return ELFFile(BytesIO((tmp/"probe").read_bytes())), (tmp/"probe.map").read_text(encoding="utf-8").splitlines()


def matches(data, pattern, align, base):
    pos = data.find(pattern)
    while pos != -1:
        if (base+pos) % align == 0:
            yield base+pos
        pos = data.find(pattern, pos+1)


def ro_layout(probe, lines, ro, rb):
    section = probe.get_section_by_name(".rodata")
    data, orig = section.data(), section["sh_addr"]
    groups, ordinary, placed, fragments = {}, [], {}, []
    for line in lines:
        if ":(.rodata." not in line:
            continue
        a, _, size, alignment, label = line.split()
        at, n, width = int(a, 16), int(size, 16), int(alignment)
        raw = data[at-orig:at-orig+n]
        if not label.startswith("<internal>"):
            ordinary.append((at, n, width, label.split("(")[-1][:-1]))
            continue
        strings = ".str1." in label
        pieces = {}
        p = 0
        while p < n:
            q = raw.index(0, p)+1 if strings else p+width
            pieces[at+p] = raw[p:q]
            p = (q+width-1) & -width
        sites = {v: list(matches(ro, v, width, rb)) for v in pieces.values()}
        # Empty strings do not occur as text operands in the live objects.
        useful = {k: v for k, v in sites.items() if k != b"\0"}
        lo, hi = shortest(useful)
        for old, value in pieces.items():
            if value == b"\0":
                continue
            new, = [p for p in sites[value] if lo <= p <= hi]
            placed[old] = new
            fragments.append(dict(value=value.hex(), va=new, choices=len(sites[value])))
        groups[label] = [lo, hi]
    at, n, w, name = ordinary[0]
    require(name == ".rodata.crc_table", name)
    first, = matches(ro, data[at-orig:at-orig+n], w, rb)
    out = bytearray()
    for at, n, width, name in ordinary:
        out.extend(bytes(-(first+len(out)) % width))
        placed[at] = first+len(out)
        out.extend(data[at-orig:at-orig+n])
    for i in probe.get_section_by_name(".rela.rodata").iter_relocations():
        field = i["r_offset"]
        start, = [a for a, n, w, name in ordinary if a <= field < a+n]
        dest = placed[start] + field-start
        require(i["r_info_type"] == 2, "jump table PC32")
        struct.pack_into("<i", out, dest-first, struct.unpack_from("<i", data, field-orig)[0] + field-dest)
    require(ro[first-rb:first-rb+len(out)] == out, "all tables and fill")
    return placed, first, bytes(out), fragments, groups


def solve(lib, tmp):
    raw = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == shared["TARGET"], "ELF identity")
    node = ELFFile(BytesIO(raw))
    frames = {r["start"]: r["end"] for r in shared["fde_extents"](raw)[1] if r["section"] == ".text"}
    text, ro = [node.get_section_by_name(s) for s in (".text", ".rodata")]
    probe, lines = link(tmp, lib)
    table = probe.get_section_by_name(".symtab")
    code = bytearray(probe.get_section_by_name(".text").data())
    start = BASE-text["sh_addr"]
    target = text.data()[start:start+len(code)]
    plt, _, relative = shared["imports"](node)
    placement, first, constants, fragments, groups = ro_layout(probe, lines, ro.data(), ro["sh_addr"])
    relro = probe.get_section_by_name(".data.rel.ro")
    old = relro["sh_addr"]
    # The first ten 16-byte compression-level entries reference placed functions.
    first_ten = [struct.unpack_from("<Q", relro.data(), 8+16*i)[0] for i in range(10)]
    config, = [s-8 for s, v in relative.items() if v == first_ten[0] and
               all(relative.get(s+16*i) == val for i, val in enumerate(first_ten))]
    fields = []
    for r in probe.get_section_by_name(".rela.text").iter_relocations():
        off, kind = r["r_offset"], r["r_info_type"]
        sym = table.get_symbol(r["r_info_sym"])
        name = sym.name
        require(kind in (2, 4, 42), "unsupported link field")
        # The probe is already linked at the expected code base. Its instruction
        # end is the byte after each four-byte field.
        src = off + 4 + struct.unpack_from("<i", code, off-BASE)[0]
        if sym["st_shndx"] == "SHN_UNDEF":
            require(name in ("memset", "__stack_chk_fail") and kind == 4, "external call")
            dest = plt[name]
        elif BASE <= src < BASE+len(code):
            dest = src
        elif old <= src < old+relro["sh_size"]:
            dest = config+(src-old)
        elif src in placement:
            dest = placement[src]
        elif src-2 in placement:
            dest = placement[src-2]+2
        else:
            raise ValueError((name, hex(off), hex(src)))
        fields.append([off, kind, name, dest])
        struct.pack_into("<i", code, off-BASE, dest-off-4)
    require(code == target, "complete text")
    require(len(fields) == 247 and len(fragments) == 38, "relocation and fragment inventory")
    require(len({f[0] for f in fields}) == len(fields), "unique fixups")
    label = "RE-002-node115-vendor-census"
    census = json.loads((HERE.with_name(label)/"census.json").read_bytes())["records"]
    records = {w["start"]: w for w in census if w["crate"] == "libz-sys"}
    objects = {}
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        obj = ELFFile(BytesIO(subprocess.check_output(["ar", "p", lib, member])))
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                continue
            section = obj.get_section(s["st_shndx"])
            if not s["st_value"] and s["st_size"] == section.data_size:
                objects[s.name] = (member, section.data())
    measured = []
    funcs = sorted((s["st_value"], s["st_size"], s.name) for s in table.iter_symbols()
                   if s["st_info"]["type"] == "STT_FUNC" and s["st_size"])
    require({a for a, _, _ in funcs} == {a for a in frames if BASE <= a < BASE + len(code)}, "FDE set")
    for va, size, name in funcs:
        member, source = objects[name]
        offset = va-BASE
        body = code[offset:offset+size]
        require(size == len(source) and frames[va] == va+size, name)
        if va in records:
            prior = records[va]
            require(name == prior["symbol"] and digest(source) == prior["source_body_sha256"], "census " + name)
            uid = f"node115-vendor-{va:x}"
        else:
            uid = f"node115-zlib-{va:x}"
        relevant = [f for f in fields if va <= f[0] < va+size]
        bad = bytearray(body)
        bad[relevant[0][0]-va if relevant else 0] ^= 1
        require(bad != target[offset:offset+size], "mutation")
        measured.append(dict(id=uid, start=va, length=size, offset=offset, symbol=name, member=member,
                             sha256=digest(body), unlinked_sha256=digest(source), fields=relevant,
                             before_raw_equal_bytes=sum(x == y for x, y in zip(source, body, strict=True)),
                             wrong_body_sha256=digest(bad)))
    require(len(measured) == 35 and len(records) == 32, "known and supplemental rows")
    require(sum(len(r["fields"]) for r in measured) == len(fields), "fields assigned")
    # Alternative entry points in the two adjacent 11-byte checksum wrappers.
    swap = {r["start"] for r in measured if r["symbol"] in ("crc32", "adler32")}
    require(len(swap) == 2, "checksum wrappers")
    alternative = code.copy()
    for off, kind, name, dest in fields:
        if dest in swap:
            other, = swap - {dest}
            struct.pack_into("<i", alternative, off-BASE, other-off-4)
    changes = sum(x != y for x, y in zip(alternative, target, strict=True))
    require(changes == 78, "swapped checksums")
    report = dict(target_sha256=digest(raw), input_sha256=LIB, roots=ROOTS, byte_count=len(code),
                  text_sha256=digest(code), text_base=BASE, config=config, fragments=fragments, groups=groups,
                  table_base=first, table_length=len(constants), table_sha256=digest(constants),
                  fields=len(fields), incorrect_checksums=changes, records=measured)
    return {"linked-code.bin": bytes(code), "linked-tables.bin": constants,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("libz", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = solve(args.libz.resolve(), Path(tmp))
    for name, content in outputs.items():
        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
            (args.output / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, "replay " + name)
        print(digest(content), name)
