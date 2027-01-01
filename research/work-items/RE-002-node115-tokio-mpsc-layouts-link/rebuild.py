"""Enumerate public Tokio MPSC sender specializations with fixed disjoint relocation predictions."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


CENSUS = "3f86a1930966d0b1c48d82a42879add0474ab04ca72201cedbae6ecb71364579"
LENGTHS = (1, 2, 3, 4, 5, 6, 8, 11, 22, 36, 47)


def compiler(directory, units):
    methods = {}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    tag = "10find_block17" if units == 1 else "5close17"
    for obj in sorted((directory/str(units)).glob("queueprobe.queueprobe.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        prefix = ".text._ZN5tokio4sync4mpsc4list11Tx$LT$T$GT$"+tag
        for i, sec in enumerate(elf.iter_sections()):
            if not sec.name.startswith(prefix):
                continue
            raw = sec.data()
            rels, = [r for r in elf.iter_sections() if r["sh_type"] == "SHT_RELA" and r["sh_info"] == i]
            syms = elf.get_section(rels["sh_link"])
            fields, names = [], []
            for entry in rels.iter_relocations():
                p, k, add = entry["r_offset"], entry["r_info_type"], entry["r_addend"]
                require(k in (2, 4, 9) and add == -4 and raw[p:p+4] == bytes(4), "relocation")
                symbol = syms.get_symbol(entry["r_info_sym"])
                name = symbol.name or elf.get_section(symbol["st_shndx"]).name
                fields.append((p, k, add))
                names.append(re.sub(r"\.llvm\.\d+$", "", name))
            require(len(raw) == (434 if units == 1 else 443) and len(fields) == 4, "profile")
            sizes = [(x.operands[1].imm-32)//256 for x in decoder.disasm(raw, 0)
                     if x.mnemonic == "mov" and x.op_str.startswith("edi, 0x") and x.operands[1].imm > 32]
            words, = sizes
            require(words not in methods, "unique size")
            methods[words] = (raw, fields, sec.name[6:].split(".llvm.")[0], names, obj.name, i)
    require(sorted(methods) == list(LENGTHS), "payloads")
    return methods


def rebuild(args):
    checked(HERE/"probe.rs", "1a189439abcbd75cdac7156d25b577be4ac90405b2bbe72a62db124627cf8783")
    checked(HERE.parent/"RE-001-node115-foundation-blocking/Cargo.lock",
            "0d93dc24e13c3e08c68a49538b361d5c0f0cdb4c9bc9ff3e851b78108c03712e")
    checked(HERE.parent/"RE-001-node115-foundation-occurrences/Cargo.lock",
            "46e8c35a44a5a6f4f21e05040bbe175c9dd08c04e574430160c24217d1a26db0")
    node = ROOT/"artifacts/node/115/hl-node"
    data = checked(node, TARGET)
    elf = ELFFile(io.BytesIO(data))
    text, eh = [elf.get_section_by_name(n) for n in (".text", ".eh_frame")]
    base = text["sh_addr"]-text["sh_offset"]
    frames = {}
    pattern = re.compile(rb"^([a-f0-9]+) +[a-f0-9]+ +[a-f0-9]+ FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)")
    with subprocess.Popen(["readelf", "--debug-dump=frames", node], stdout=subprocess.PIPE) as child:
        for line in child.stdout:
            found = pattern.search(line)
            if not found:
                continue
            offset, a, b = (int(x, 16) for x in found.groups())
            if text["sh_addr"] <= a < b <= text["sh_addr"]+text["sh_size"]:
                require(a not in frames, "duplicate FDE")
                frames[a] = b, eh["sh_offset"]+offset
        require(child.wait() == 0, "readelf")

    def read(addr):
        return data[addr-base:frames[addr][0]-base]

    prior = json.loads(checked(HERE.parent/"RE-002-node115-tokio-mpsc-census-link/linked-comparison.json", CENSUS))
    rows = {r["start"]: r for r in prior["records"]}
    records, templates, trials, source, packed = [], [], [], bytearray(), bytearray()
    for units, starts, donors in (
        (1, [0x2ccf750, 0x2ccfad0, 0x2ccfe50, 0x2cd0010, 0x2cd0390], [0x2ccf910, 0x2ccfc90, 0x2cd01d0]),
        (16, [0x581ba80, 0x581bc40, 0x581be00, 0x581bfc0], [0x581c180, 0x581c340, 0x581c500]),
    ):
        methods = compiler(args.target_dir, units)
        refs = methods[1][1]
        for words, (raw, sites, symbol, names, unit, index) in sorted(methods.items()):
            require(sites == refs, "common relocation layout")
            templates.append(dict(units=units, words=words, symbol=symbol, offset=len(source), names=names,
                                  length=len(raw), sha256=digest(raw), section_index=index, unit=unit))
            source.extend(raw)
        destinations = []
        for p, k, add in refs:
            values = set()
            for u in donors:
                require(u not in starts and digest(read(u)) == rows[u]["sha256"], "disjoint source")
                field, = [f for f in rows[u]["builds"][0]["fields"] if f[0] == p]
                require((field[1], field[4]) == (k, add) and field[3] == pc(read(u), u, p), "donor operand")
                values.add(field[3])
            dst, = values
            destinations.append(dst)
        for va in starts:
            end, fde = frames[va]
            target = read(va)
            winners = []
            for words, (raw, sites, name, names, unit, index) in sorted(methods.items()):
                fields = [[p, k, sym, dst, add] for (p, k, add), sym, dst
                          in zip(sites, names, destinations, strict=True)]
                image = apply(raw, va, fields)
                require(len(image) == end-va, "complete FDE")
                diff = sum(a != b for a, b in zip(target, image))
                trials.append([va, words, digest(image), diff])
                if diff == 0:
                    winners.append((words, fields, image))
            (words, fields, image), = winners
            raw, _, name, _, unit, index = methods[words]
            controls = []
            for i, field in enumerate(fields):
                trial = [r.copy() for r in fields]
                trial[i][3] += 8
                wrong = apply(raw, va, trial)
                require(wrong != target, "shift")
                controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
            build = dict(unit=unit, section_index=index, symbol=name, fields=fields, donors=donors, units=units, words=words,
                         controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
            info = dict(start=va, end=end, length=end-va, fde=fde, component="foundation",
                        dependency="vendored-crates", builds=[build], unlinked_sha256=digest(raw),
                        sha256=digest(image), offset=len(packed), id=f"node115-tokio-mpsc-layouts-{va:x}",
                        status="new", before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
            records.append(info)
            packed.extend(image)
    report = dict(target_sha256=TARGET, census_sha256=CENSUS, records=records, templates=templates,
                  trials=trials, source_sha256=digest(source), code_bytes=len(packed), code_sha256=digest(packed))
    return {"unlinked-code.bin": source, "linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
