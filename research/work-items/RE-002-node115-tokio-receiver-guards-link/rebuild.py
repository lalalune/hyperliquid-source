"""Reconstruct Tokio receiver guards and shared channel release from sender compiler sections."""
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
PROBE = "5d187a95f8bd4f76fc0e61a58fe77a2492d5cc2500075dda09c5bde481617bd1"
PUSH = "128c619aa627d6f49f2ad28b8fc8ab0a20dee131955e2314743d0aef4d8935d6"
DONORS = {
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
    name = 'ArcInner' if length != 112 else 'Guard'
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
            require("3pop17" in names[0], "first call")
            options.append((raw, fields, dict(symbol=sec.name[6:].split(".llvm.")[0], names=names,
                                               unit=obj.name, section_index=i)))
    require(len(options) == {112: 4, 196: 2, 205: 4}[length], "compiler options")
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

    links = caller(0x2cd9a10)
    require(len(links) == 6, "receiver parent")
    donors = dict(DONORS)
    donors["pop2"] = [links[i] for i in (0, 2, 3)]
    donors["payload"] = [links[i] for i in (1, 4)]
    donors["pop5"] = caller(0x2cda0b0)[:3]
    for key in ("pop2", "payload", "pop5"):
        fixed[key], = {pc(read(v), v, p) for v, p in donors[key]}
    symbols = {}
    for key, block in (("pop2", 0x220), ("pop5", 0x520)):
        t, = [s for s in library["templates"] if s["units"] == 1 and s["block"] == block]
        raw = corpus[t["offset"]:t["offset"]+t["length"]]
        dest = fixed[key]
        require(digest(raw) == t["sha256"] and apply(raw, dest, t["fields"]) == read(dest), "layout")
        symbols[key] = t["symbol"]
    return dict(donors=donors, constants=fixed, symbols=symbols)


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

    sender = HERE.parent/"RE-002-node115-tokio-mpsc-senders-link"
    checked(sender/"release.rs", PROBE)
    checked(sender/"push.rs", PUSH)
    proof = predict(elf, frames, read)
    records, trials, alternatives = [], [], []
    original, packed = bytearray(), bytearray()
    for va, profile, names in (
        (0x2c8f050, "release", "pop5 free unwind panic"),
        (0x2c8fe60, "push", "pop2 payload free unwind panic"),
        (0x2c92fb0, "release", "pop5 pop5 cleanup"),
    ):
        roles = names.split()
        end, fde = frames[va]
        options = compiler(args.target_dir, profile, end-va)
        winners = []
        for raw, sites, build in options:
            fields = [[p, k, n, proof["constants"][key], add] for (p, k, add), n, key in
                      zip(sites, build["names"], roles, strict=True)]
            image = apply(raw, va, fields)
            target = read(va)
            trials.append(dict(start=va, offset=len(original), symbol=build["symbol"], fields=fields,
                               sha256=digest(raw), linked_sha256=digest(image),
                               differences=sum(a != b for a, b in zip(target, image))))
            original.extend(raw)
            if target == image:
                winners.append((raw, fields, build, image))
        (raw, fields, build, image), = winners
        if roles[0] == "pop5":
            require(all(f[2] == proof["symbols"]["pop5"] for f, k in zip(fields, roles) if k == "pop5"),
                    "five-word pop symbol")
        controls = []
        for i, (field, role) in enumerate(zip(fields, roles, strict=True)):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
            if role.startswith("pop"):
                trial[i][3] = proof["constants"]["pop2" if role == "pop5" else "pop5"]
                wrong = apply(raw, va, trial)
                require(wrong != target, "alternate pop")
                alternatives.append([va, field[0], trial[i][3], digest(wrong),
                                     sum(a != b for a, b in zip(target, wrong))])
        build.update(fields=fields, roles=roles, profile=profile, controls=controls, control_offset=controls[0][0],
                     control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=end-va, fde=fde, component="foundation",
                    dependency="rust-core", builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed), status="new", id=f"node115-tokio-receiver-guards-{va:x}",
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, proof=proof, records=records, trials=trials, alternatives=alternatives,
                  options_sha256=digest(original), code_bytes=len(packed), code_sha256=digest(packed))
    return {"guard-options.bin": original, "linked-code.bin": packed,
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
