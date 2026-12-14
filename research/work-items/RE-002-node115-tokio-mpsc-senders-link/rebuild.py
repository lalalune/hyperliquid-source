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


def compiler(directory, units):
    methods = {}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    if units == "push":
        prefix = ".text._ZN5tokio4sync4mpsc4list11Tx$LT$T$GT$4push17"
    else:
        prefix = (".text._ZN82_$LT$tokio..sync..mpsc..chan..Tx$LT$T$C$S$GT$$u20$as$u20$core"
                  "..ops..drop..Drop$GT$4drop17")
    for obj in sorted((directory/str(units)).glob("queueprobe.queueprobe.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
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
            require([k for p, k, a in fields] in ([9, 9, 2, 9], [9, 9, 2, 9, 4, 4, 9]), "sender profile")
            sizes = [x.operands[1].imm for x in decoder.disasm(raw, 0)
                     if x.mnemonic == "mov" and x.op_str.startswith("edi, 0x")]
            block, = sizes
            require((block-32) % 256 == 0 and digest(raw) not in methods, "block size")
            methods[digest(raw)] = (raw, fields, sec.name[6:].split(".llvm.")[0], names, obj.name, i, block)
    require(len(methods) == (4 if units == "push" else 7), "probe methods")
    return methods


def rebuild(args):
    checked(HERE/"push.rs", "128c619aa627d6f49f2ad28b8fc8ab0a20dee131955e2314743d0aef4d8935d6")
    checked(HERE/"release.rs", "5d187a95f8bd4f76fc0e61a58fe77a2492d5cc2500075dda09c5bde481617bd1")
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
    donors = [0x581c180, 0x581c340, 0x581c500]
    unwinding = [0x15fb550, 0x15fb750]
    common, witnesses = [], []
    for group, indices in ((donors, range(4)), (unwinding, [-2, -1])):
        for i in indices:
            refs = []
            for u in group:
                require(digest(read(u)) == rows[u]["sha256"], "disjoint source")
                p, k, name, dst, add = rows[u]["builds"][0]["fields"][i]
                require(add == -4 and pc(read(u), u, p) == dst, "witness")
                refs.append([u, p])
            destination, = {pc(read(u), u, p) for u, p in refs}
            witnesses.append(refs)
            common.append(destination)

    pools = prior["proof"]["pools"]
    records, templates, trials, source, packed = [], [], [], bytearray(), bytearray()
    alternatives = []
    pair = {0x581b0c0: 0x581b2b0, 0x581b2b0: 0x581b0c0}
    for units, starts in (
        ("release", [0x14e37d0, 0x16fbbc0]),
        ("push", [0x581a4f0, 0x581a6e0, *pair]),
    ):
        methods = compiler(args.target_dir, units)
        if units == "push":
            drop, = {names[4] for raw, sites, _, names, *_ in methods.values() if len(sites) == 7}
            require("queueprobe..Frame" in drop, "shared drop")
        prepared = []
        for h, (raw, sites, symbol, names, unit, index, block) in sorted(methods.items()):
            spec = dict(units=units, symbol=symbol, offset=len(source), block=block, sites=sites, names=names,
                        length=len(raw), sha256=h, section_index=index, unit=unit)
            prepared.append((len(templates), raw, spec))
            templates.append(spec)
            source.extend(raw)
        for rank, va in enumerate(starts):
            end, fde = frames[va]
            references, destinations = witnesses[:4], common[:4]
            if units == "release":
                v, p, dst = prior["proof"]["callers"][rank]
                require(v not in starts and pc(read(v), v, p) == dst == pools["block"][rank], "block source")
                references[2], destinations[2] = [[v, p]], dst
            if va in pair:
                other = pair[va]
                body = read(other)
                p = len(body)-18
                require(other != va and body[p-1] == 0xe8 and pc(body, other, p) in frames, "peer cleanup")
                references.extend([[[other, p]], *witnesses[4:]])
                destinations.extend([pc(body, other, p), *common[4:]])
            target = read(va)
            winners = []
            for key, raw, spec in prepared:
                if len(spec["sites"]) != len(destinations):
                    continue
                fields = [[p, k, name, dst, add] for (p, k, add), name, dst
                          in zip(spec["sites"], spec["names"], destinations, strict=True)]
                image = apply(raw, va, fields)
                diff = sum(a != b for a, b in zip(target, image))
                trials.append([va, key, digest(image), len(image)-len(target), diff])
                if len(image) == len(target) and diff == 0:
                    winners.append((key, raw, fields, spec, image))
            (key, raw, fields, spec, image), = winners
            controls = []
            for i, field in enumerate(fields):
                trial = [r.copy() for r in fields]
                trial[i][3] += 8
                wrong = apply(raw, va, trial)
                require(wrong != target, "shift")
                controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
            for alternative in pools["block"]:
                if alternative == fields[2][3]:
                    continue
                different = [f.copy() for f in fields]
                different[2][3] = alternative
                wrong = apply(raw, va, different)
                require(wrong != target, "other location")
                alternatives.append([va, alternative, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
            build = dict(unit=spec["unit"], section_index=spec["section_index"], symbol=spec["symbol"],
                         fields=fields, witnesses=references, template=key, controls=controls, control_offset=controls[0][0],
                         control_sha256=controls[0][1])
            info = dict(start=va, end=end, length=end-va, fde=fde, component="foundation",
                        dependency="vendored-crates", builds=[build], unlinked_sha256=digest(raw),
                        sha256=digest(image), offset=len(packed), id=f"node115-tokio-mpsc-senders-{va:x}",
                        status="new", before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
            records.append(info)
            packed.extend(image)
    report = dict(target_sha256=TARGET, census_sha256=CENSUS, records=records, templates=templates,
                  pools=pools, alternatives=alternatives,
                  trials=trials, source_sha256=digest(source), code_bytes=len(packed), code_sha256=digest(packed))
    return {"unlinked-code.bin": source, "linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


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
