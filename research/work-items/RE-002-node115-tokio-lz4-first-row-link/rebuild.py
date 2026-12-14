"""Resolve the standalone Map::try_fold for the first nonempty compression row."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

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


BASE = "research/work-items/"
OLDER = BASE+"RE-002-node115-tokio-lz4-collector-link/"
PINS = {OLDER+"linked-comparison.json": "d71c2207813d813103ebeaf5d2ea8780910438eb022358592df901d751bcd7f2",
        OLDER+"iterator-negative.bin": "3cbbebf9503254439e937407ac3eb7fe0697ec0db694e984223bd00bc5357c52"}
WINDOWS = "a6aa4b6efa53d70cf629a8ba74226b83a9ba2d3e2b3e504eb39425d776624bc1"


def compiler(directory):
    found = {}
    for path in sorted(directory.glob("drain.drain.*.rcgu.o")):
        payload = path.read_bytes()
        elf = ELFFile(io.BytesIO(payload))
        require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "ET_REL")
        secs = list(elf.iter_sections())
        for fn in elf.get_section_by_name(".symtab").iter_symbols():
            if fn["st_info"]["type"] != "STT_FUNC":
                continue
            if "8try_fold" not in fn.name:
                continue
            role = "iterator"
            i = fn["st_shndx"]
            raw = secs[i].data()
            require(fn["st_size"] == len(raw) and fn["st_value"] == 0 and role not in found, role)
            table, = [r for r in secs if r["sh_type"] == "SHT_RELA" and r["sh_info"] == i]
            labels = secs[table["sh_link"]]
            refs, literals = [], []
            for rel in table.iter_relocations():
                p, k, a = rel["r_offset"], rel["r_info_type"], rel["r_addend"]
                sym = labels.get_symbol(rel["r_info_sym"])
                require(k == 2 and a == -4 and raw[p:p+4] == bytes(4), "relocation")
                section = secs[sym["st_shndx"]]
                require(section.name == ".rodata.cst16", "conversion constant")
                start = sym["st_value"]
                literals.append(section.data()[start:start+16])
                refs.append([p, k, sym.name, a])
            found[role] = fn.name, raw, refs, literals
            print(role, path.name, "section", i, "object", digest(payload), "code", digest(raw))
    name, raw, refs, literals = found["iterator"]
    require("adapters..map..Map" in name and len(refs) == len(literals) == 2, "iterator")
    return name, raw, refs, literals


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

    ledger = json.loads(checked(args.registry, WINDOWS))
    old = {r["start"]: r for r in ledger["windows"] if r["target"] == "node115"}

    files = {key: checked(args.input_root/key, value) for key, value in PINS.items()}
    previous = files[OLDER+"iterator-negative.bin"]
    trace = json.loads(files[OLDER+"linked-comparison.json"])
    negative = trace["iterator"]
    require(len(previous) == negative["raw_length"] == 405 and digest(previous) == negative["raw_sha256"],
            "prior specialization")
    # Identify the candidate FDE from the existing call site. The callee
    # comparison is independent of how the caller was previously placed.
    caller = 0x477d970
    require(read(caller)[32] == 0xe8, "direct call")
    va = pc(read(caller), caller, 33)
    require(va == 0x4782260 and va not in old, "new address")
    end, fde = frames[va]
    name, raw, refs, constants = compiler(args.target_dir)
    require(end-va == len(raw) == 406, "extent")
    ro = elf.get_section_by_name(".rodata")
    start, literals = ro["sh_addr"], ro.data()

    def unique(c):
        require(len(c) == 16 and literals.count(c) == 1, "conversion pool")
        return start+literals.index(c)

    first, second = [unique(c) for c in constants]
    options = {first: [second], second: [first]}
    fields = [[p, k, label, dst, a] for (p, k, label, a), dst in zip(refs, (first, second), strict=True)]
    image = apply(raw, va, fields)
    target = read(va)
    require(image == target, "unmasked mismatch")
    require(negative["start"] == va and negative["end"] == end and negative["target_sha256"] == digest(target),
            "prior target")
    alternatives, controls = [], []
    for i, (p, k, _, dest, a) in enumerate(fields):
        trial = [r.copy() for r in fields]
        trial[i][3] += 8
        wrong = apply(raw, va, trial)
        require(wrong != target, "shift")
        controls.append([p, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
        for other in options.get(dest, []):
            trial[i][3] = other
            wrong = apply(raw, va, trial)
            require(wrong != target, "alternate")
            alternatives.append([va, p, other, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
    build = dict(fields=fields, symbol=name, controls=controls, control_offset=controls[0][0],
                 control_sha256=controls[0][1])
    item = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image), offset=0,
                unlinked_sha256=digest(raw), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)),
                id="node115-tokio-lz4-first-row-4782260", status="new", earlier_negative=negative,
                component="transport", dependency="rust-core")
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, caller=[caller, 33],
                  source_sha256=digest(raw), records=[item], alternatives=alternatives,
                  constants=[digest(c) for c in constants], code_bytes=len(image), code_sha256=digest(image))
    return {"unlinked-code.bin": raw, "linked-code.bin": image,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--input-root", type=Path, default=Path("."))
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
