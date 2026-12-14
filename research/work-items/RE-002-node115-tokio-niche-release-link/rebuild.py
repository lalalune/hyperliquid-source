"""Reconstruct Tokio unbounded channel teardown from public API probes."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
POPS = "e4e31ccff7c8b26eb33013db279772d4ed4092a03df4d0e1e56b23636000d438"
RAW = "61dc2001863df26331cda9b2012d17365c11a5c2eb8e5748f74faab91911806a"
PROBE = "d2f8de063be1759d816a12843886e71b471ba2487f62803c8526831142133087"
OWNER = "2842103c4a4afc6e2e21886937704e6a0c0377b13f768650e7e76c8191166461"
DONORS = {
    "arc": [[0x2c90640, 38], [0x2c90640, 122], [0x581a8b0, 492]],
    "pop3": [[0x2cddeb0, 183], [0x2cddeb0, 257]],
    "pop4": [[0x2ce0f40, 183], [0x2ce0f40, 257]],
    "drop4": [[0x2c8fe60, 74], [0x2c93510, 122]],
    "pop8": [[0x2c8e400, 58]],
    "drop8": [[0x2c8e400, 72]],
    "pop22": [[0x2c90380, 58]],
    "drop22": [[0x2c90380, 72]],
    "pop47": [[0x2c8e830, 58]],
    "drop47": [[0x2c8e830, 73]],
    "wake": [[0x14e3600, 113], [0x16fb9f0, 113]],
    "cleanup": [[0x14e3600, 406], [0x16fb9f0, 403]],
    "notify": [[0x14e3600, 420], [0x16fb9f0, 417]],
    "free": [[0x14d4a80, 92], [0x16f3020, 94]],
    "unwind": [[0x15fb550, 487], [0x15fb750, 449]],
    "panic": [[0x14d4a80, 193], [0x16f3020, 211]],
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


def compiler(directory, profile, length):
    name = "ArcInner" if length in (230, 247, 196, 199) else "chan..Rx"
    options = []
    for obj in sorted((directory/profile).glob("queueprobe.queueprobe.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        for i, sec in enumerate(elf.iter_sections()):
            if not sec.name.startswith(".text.") or name not in sec.name or "mpsc..chan" not in sec.name:
                continue
            raw = sec.data()
            if len(raw) != length:
                continue
            rel, = [r for r in elf.iter_sections() if r["sh_type"] == "SHT_RELA" and r["sh_info"] == i]
            syms = elf.get_section(rel["sh_link"])
            fields, names = [], []
            for entry in rel.iter_relocations():
                p, k, add = entry["r_offset"], entry["r_info_type"], entry["r_addend"]
                require(k in (4, 9) and add == -4 and raw[p:p+4] == bytes(4), "object relocation")
                symbol = syms.get_symbol(entry["r_info_sym"])
                label = symbol.name or elf.get_section(symbol["st_shndx"]).name
                fields.append((p, k, add))
                names.append(re.sub(r"\.llvm\.\d+$", "", label))
            require(any("3pop17" in n for n in names), "pop")
            options.append((raw, fields, dict(symbol=sec.name[6:].split(".llvm.")[0], names=names,
                                               unit=obj.name, section_index=i)))
    require(len(options) == {130: 2, 148: 1, 230: 1, 247: 1, 189: 1, 216: 1, 436: 2, 434: 2, 196: 2, 199: 2}[length], "compiler options")
    return options


def predict(elf, frames, read):
    receiver = HERE.parent/"RE-002-node115-tokio-mpsc-receivers-link"
    library = json.loads(checked(receiver/"linked-comparison.json", POPS))
    corpus = checked(receiver/"unlinked-code.bin", RAW)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    fixed = {}
    for key, donors in DONORS.items():
        fixed[key], = {pc(read(u), u, p) for u, p in donors}

    def caller(v):
        return [[v, i.address-v+i.imm_offset] for i in decoder.disasm(read(v), v)
                if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM
                and i.operands[0].imm != fixed["unwind"]]

    symbols = {}
    for n in (3, 4, 8, 22, 47):
        key, block = "pop"+str(n), 256*n+32
        dest = fixed[key]
        r, = [r for r in library["records"] if r["start"] == dest]
        t = library["templates"][r["builds"][0]["template"]]
        raw = corpus[t["offset"]:t["offset"]+t["length"]]
        require(t["block"] == block and digest(raw) == t["sha256"]
                and apply(raw, dest, t["fields"]) == read(dest), "layout")
        symbols[key] = t["symbol"]

    for n in (8, 22, 47):
        candidates = []
        pop, drop = fixed["pop"+str(n)], fixed["drop"+str(n)]
        for va, (end, _) in frames.items():
            if end-va not in (130, 148):
                continue
            fields = caller(va)
            if [pc(read(va), va, p) for _, p in fields] != [pop, pop, drop]:
                continue
            if pc(read(va), va, end-va-4) == fixed["cleanup"]:
                candidates.append(va)
        fixed["guard"+str(n)], = candidates
    return dict(donors=DONORS, constants=fixed, symbols=symbols)


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def rebuild(args):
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

    checked(HERE/"probe.rs", PROBE)
    checked(HERE/"owner.rs", OWNER)
    proof = predict(elf, frames, read)
    records, trials, alternatives = [], [], []
    original, packed = bytearray(), bytearray()
    misses = {0x2c8e400: (8, 0x2cda410), 0x2c90380: (22, 0x2cd9850), 0x2c8e830: (47, 0x2cd9d00)}
    families = [
        (0x2c91b60, "pop4 drop4 drop4 free unwind panic"),
        (0x2c91df0, "arc pop3 arc free unwind panic"),
        (0x2c92830, "pop8 pop8 drop8 cleanup"),
        (0x2c929d0, "pop47 pop47 drop47 cleanup"),
        (0x2c936b0, "pop22 pop22 drop22 cleanup"),
        (0x2cd9850, "wake pop22 drop22 pop22 pop22 drop22 cleanup notify guard22 unwind panic"),
        (0x2cd9d00, "wake pop47 drop47 pop47 pop47 drop47 cleanup notify guard47 unwind panic"),
        (0x2cda410, "wake pop8 drop8 pop8 pop8 drop8 cleanup notify guard8 unwind panic"),
        (0x2cdaa80, "pop4 drop4 pop4 drop4 cleanup"),
        (0x2cdab40, "pop3 arc pop3 arc cleanup"),
    ]
    for va, names in families+[(v, "remote payload free unwind panic") for v in misses]:
        roles = names.split()
        destinations = dict(proof["constants"])
        if va in misses:
            n, parent = misses[va]
            destinations.update(remote=pc(read(parent), parent, 250), payload=pc(read(parent), parent, 280))
        end, fde = frames[va]
        options = compiler(args.target_dir, ".", end-va)
        winners = []
        for raw, sites, build in options:
            fields = [[p, k, n, destinations[key], add] for (p, k, add), n, key in
                      zip(sites, build["names"], roles, strict=True)]
            image = apply(raw, va, fields)
            target = read(va)
            trials.append(dict(start=va, roles=roles, offset=len(original), symbol=build["symbol"], fields=fields,
                               sha256=digest(raw), linked_sha256=digest(image),
                               differences=sum(a != b for a, b in zip(target, image))))
            original.extend(raw)
            if target == image:
                winners.append((raw, fields, build, image))
        if va in misses:
            require(not winners and min(t["differences"] for t in trials if t["start"] == va) == 2,
                    "expected unresolved layout")
            continue
        (raw, fields, build, image), = winners
        controls = []
        for i, (field, role) in enumerate(zip(fields, roles, strict=True)):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
            if role.startswith("pop"):
                trial[i][3] = proof["constants"]["pop4" if role == "pop3" else "pop3"]
                wrong = apply(raw, va, trial)
                require(wrong != target, "alternate pop")
                alternatives.append([va, field[0], trial[i][3], digest(wrong),
                                     sum(a != b for a, b in zip(target, wrong))])
        build.update(fields=fields, roles=roles, controls=controls, control_offset=controls[0][0],
                     control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=end-va, fde=fde, component="foundation",
                    dependency="rust-core" if build["symbol"].startswith("_ZN4core") else "vendored-crates",
                    builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed), status="new", id=f"node115-tokio-niche-release-{va:x}",
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, proof=proof, misses=misses, records=records, trials=trials, alternatives=alternatives,
                  options_sha256=digest(original), code_bytes=len(packed), code_sha256=digest(packed))
    return {"guard-options.bin": original, "linked-code.bin": packed,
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
