"""Enumerate public Tokio MPSC receiver specializations with fixed disjoint relocation predictions."""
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
PRIOR = {
    0x2ccf230: "61bdbf76c7e571e41f9bfb199bf9287d7abbb666f13dd3a43d546e08bb34f846",
    0x58193b0: "cb2c1b3a68675423915bb362886776332792f014ad0ff82ddfaacafb5d50ce2d",
}


def compiler(directory, units):
    methods = {}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    tag = "3pop17"
    for obj in sorted((directory/str(units)).glob("queueprobe.queueprobe.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        prefix = ".text._ZN5tokio4sync4mpsc4list11Rx$LT$T$GT$"+tag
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
            require([k for p, k, a in fields] in ([9, 2, 9], [9, 9, 2, 9]), "receiver profile")
            sizes = [x.operands[1].imm for x in decoder.disasm(raw, 0)
                     if x.mnemonic == "mov" and x.op_str.startswith("esi, 0x")]
            block, = sizes
            require((block-32) % 256 == 0 and digest(raw) not in methods, "block size")
            methods[digest(raw)] = (raw, fields, sec.name[6:].split(".llvm.")[0], names, obj.name, i, block)
    require(len(methods) == 15, "probe methods")
    return methods


def rebuild(args):
    checked(HERE/"probe.rs", "c35f3aaeb37ccebea292299bcece292086bdba8ed28a882f4d377ac085b988f5")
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
    donors = [0x14e2430, 0x16f6810, 0x581a100]
    values = {}
    for u in donors:
        require(digest(read(u)) == rows[u]["sha256"], "independent donor")
        for p, k, label, dst, add in rows[u]["builds"][0]["fields"]:
            if k != 9:
                continue
            require(dst == pc(read(u), u, p), "donor operand")
            values.setdefault(dst, []).append([u, p])
    by_role = {}
    for label, pos in (("deallocate", 0), ("panic", -1)):
        by_role[label], = {r["builds"][0]["fields"][pos][3] for u, r in rows.items() if u in donors}
    by_role["copy"], = set(values)-set(by_role.values())
    require(all(len(members) >= 2 for members in values.values()), "donor agreement")
    pools = prior["proof"]["pools"]
    records, templates, trials, source, packed = [], [], [], bytearray(), bytearray()
    alternatives = []
    for units, lo, hi, count, rank in (
        (1, 0x2cce430, 0x2ccf750, 11, 2),
        (16, 0x58189f0, 0x5819f10, 11, 4),
    ):
        v, p, d = prior["proof"]["callers"][rank]
        require(not lo <= v < hi and pc(read(v), v, p) == d == pools["block"][rank], "location witness")
        starts = sorted(va for va in frames if lo <= va < hi)
        require(len(starts) == count and starts[0] == lo and
                all((frames[a][0]+15) & ~15 == b for a, b in zip(starts, starts[1:]+[hi])), "receiver run")
        methods = compiler(args.target_dir, units)
        prepared = []
        for h, (raw, sites, symbol, names, unit, index, block) in sorted(methods.items()):
            destinations = [by_role["deallocate"]]
            if len(sites) == 4:
                destinations.append(by_role["copy"])
            destinations.extend([pools["list"][rank], by_role["panic"]])
            fields = [[p, k, sym, dst, add] for (p, k, add), sym, dst
                      in zip(sites, names, destinations, strict=True)]
            spec = dict(units=units, symbol=symbol, offset=len(source), block=block, fields=fields,
                        length=len(raw), sha256=h, section_index=index, unit=unit)
            prepared.append((len(templates), raw, fields, spec))
            templates.append(spec)
            source.extend(raw)
        for va in starts:
            end, fde = frames[va]
            target = read(va)
            winners = []
            for key, raw, fields, spec in prepared:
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
            for alternative in pools["list"]:
                if alternative == fields[-2][3]:
                    continue
                different = [f.copy() for f in fields]
                different[-2][3] = alternative
                wrong = apply(raw, va, different)
                require(wrong != target, "other location")
                alternatives.append([va, alternative, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
            build = dict(unit=spec["unit"], section_index=spec["section_index"], symbol=spec["symbol"],
                         fields=fields, template=key, controls=controls, control_offset=controls[0][0],
                         control_sha256=controls[0][1])
            info = dict(start=va, end=end, length=end-va, fde=fde, component="foundation",
                        dependency="vendored-crates", builds=[build], unlinked_sha256=digest(raw),
                        sha256=digest(image), offset=len(packed), id=f"node115-tokio-mpsc-receivers-{va:x}",
                        status="new", before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
            if va in PRIOR:
                require(PRIOR[va] == digest(raw), "RE-012 predecessor")
                info.update(status="upgrade", id=f"node115-channels-{va:x}", component="transport",
                            prior_sha256=PRIOR[va])
            records.append(info)
            packed.extend(image)
    report = dict(target_sha256=TARGET, census_sha256=CENSUS, records=records, templates=templates,
                  operands=values, roles=by_role, pools=pools, alternatives=alternatives,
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
