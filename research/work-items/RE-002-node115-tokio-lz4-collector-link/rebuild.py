"""Resolve the complete 780-byte compression snapshot collector from two-crate Rust code."""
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


BASE = "research/work-items/"
PINS = {BASE+"RE-012-node115-tcp-stream-polls/rebuilt.hex": "fa42e2b38d2a57fe1300595f36099d6488ccaf747082ad7821a1b8498a3a317e"}
WINDOWS = "a6aa4b6efa53d70cf629a8ba74226b83a9ba2d3e2b3e504eb39425d776624bc1"


def compiler(directory):
    found = {}
    for path in sorted(directory.glob("transport.drain.*.rcgu.o")):
        payload = path.read_bytes()
        elf = ELFFile(io.BytesIO(payload))
        require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "ET_REL")
        secs = list(elf.iter_sections())
        for fn in elf.get_section_by_name(".symtab").iter_symbols():
            if fn["st_info"]["type"] != "STT_FUNC":
                continue
            if "SpecFromIterNested" in fn.name:
                role = "collector"
            elif "8try_fold" in fn.name:
                role = "iterator"
            else:
                continue
            i = fn["st_shndx"]
            raw = secs[i].data()
            require(fn["st_size"] == len(raw) and fn["st_value"] == 0 and role not in found, role)
            table, = [r for r in secs if r["sh_type"] == "SHT_RELA" and r["sh_info"] == i]
            labels = secs[table["sh_link"]]
            refs, literals = [], []
            for rel in table.iter_relocations():
                p, k, a = rel["r_offset"], rel["r_info_type"], rel["r_addend"]
                sym = labels.get_symbol(rel["r_info_sym"])
                require(k in (2, 4, 9) and a == -4 and raw[p:p+4] == bytes(4), "relocation")
                if k == 2:
                    section = secs[sym["st_shndx"]]
                    require(section.name == ".rodata.cst16", "conversion constant")
                    start = sym["st_value"]
                    literals.append(section.data()[start:start+16])
                refs.append([p, k, sym.name, a])
            found[role] = fn.name, raw, refs, literals
            print(role, path.name, "section", i, "object", digest(payload), "code", digest(raw))
    name, raw, refs, literals = found["collector"]
    it_name, it_raw, it_refs, it_literals = found["iterator"]
    require(refs[0][2] == it_name and "adapters..map..Map" in it_name, "Map::try_fold")
    require(len(literals) == 2 and literals == it_literals and len(it_refs) == 2, "shared conversion")
    require(len(refs) == 8 and refs[1][2] == "_rjem_malloc" and "do_reserve_and_handle" in refs[2][2]
            and "handle_error" in refs[5][2] and refs[6][2] == "_rjem_sdallocx"
            and refs[7][2] == "_Unwind_Resume", "external dependencies")
    normalized = [[p, k, name.split("17h")[0], a] for p, k, name, a in refs]
    return name.split("17h")[0], raw, normalized, literals, it_raw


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
    syms = elf.get_section_by_name(".dynsym")
    dynamic, got = {}, {}
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 8:
            dynamic[r["r_offset"]] = r["r_addend"]
        if r["r_info_type"] == 6:
            key = syms.get_symbol(r["r_info_sym"]).name
            got.setdefault(key, []).append(r["r_offset"])
    ro = elf.get_section_by_name(".rodata")
    start, literals = ro["sh_addr"], ro.data()

    name, raw, refs, constants, it_raw = compiler(args.target_dir)
    va = 0x477d970
    row = old[va]
    end, fde = frames[va]
    require(len(raw) == end-va == 780 and row["end"] == end, "extent")
    src = row["source"]
    body = bytes.fromhex(checked(args.input_root/src["path"], PINS[src["path"]]).decode())
    previous = body[src["offset"]:src["offset"]+src["length"]]
    require(len(previous) == 1039 and digest(previous) == src["body_sha256"], "prior negative")

    def exact_site(addr, label):
        record = old[addr]
        require(addr != va and label in record["label"] and record["target_body_sha256"]
                == record["source"]["body_sha256"] == digest(read(addr)), "helper "+hex(addr))
        return addr

    def relative(u, label):
        exact_site(u, label)
        p, = [p for p, addr in dynamic.items() if addr == u]
        return p

    def literal(c):
        require(len(c) == 16 and literals.count(c) == 1, "unique literal")
        return start+literals.index(c)

    floating = [literal(c) for c in constants]
    # Classify by the three saturations, counter payload offset and two
    # conversion constants. There is no function-size filter in this search.
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    pairs = re.compile(rb"[\x48-\x4f]\x0f\x42[\xc0-\xff][\x48-\x4f]\x0f\x43[\xc0-\xff]")

    def compatible(addr):
        ins = list(decoder.disasm(read(addr), addr))
        calls = sum(i.mnemonic == "call" for i in ins)
        swaps = sum(i.mnemonic == "xchg" and i.disp == 16 for i in ins)
        pool = [i.address+i.size+o.mem.disp for i in ins for o in i.operands
                if o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP]
        return not calls and swaps == 3 and pool == floating

    require(len(pairs.findall(it_raw)) == 3 and len(pairs.findall(raw)) == 3, "compiler saturation")
    candidates = sorted(u for u in frames if u != va and len(pairs.findall(read(u))) == 3)
    iterator, = [u for u in candidates if compatible(u)]
    require(frames[iterator][0]-iterator == 406 and len(it_raw) == 405, "iterator negative")
    negative = dict(start=iterator, end=frames[iterator][0], target_sha256=digest(read(iterator)),
                    symbol=refs[0][2], raw_length=len(it_raw), raw_sha256=digest(it_raw),
                    status="length mismatch", candidates=candidates)
    reserve_sites = sorted((u for u, r in old.items() if "do_reserve_and_handle" in r["label"]
                            and "RawVecInner" in r["label"] and r["target_body_sha256"] == r["source"]["body_sha256"]),
                           key=lambda u: (abs(va-u), u))
    reserve = exact_site(reserve_sites[0], "do_reserve_and_handle")
    malloc = relative(0x6355830, "_rjem_malloc")
    failure = relative(0x141e264, "handle_error")
    dealloc = relative(0x635de30, "_rjem_sdallocx")
    unwind = pc(read(0x5cef850), 0x5cef850, 126)
    places = [iterator, malloc, reserve, *floating, failure, dealloc, unwind]
    options = {iterator: candidates, reserve: reserve_sites, malloc: [dealloc], failure: [malloc],
               dealloc: [malloc], floating[0]: [floating[1]], floating[1]: [floating[0]]}
    fields = [[p, k, label, dst, a] for (p, k, label, a), dst in zip(refs, places, strict=True)]
    image = apply(raw, va, fields)
    target = read(va)
    require(image == target and digest(image) == row["target_body_sha256"], "unmasked mismatch")
    alternatives, controls = [], []
    for i, (p, k, _, dest, a) in enumerate(fields):
        trial = [r.copy() for r in fields]
        trial[i][3] += 8
        wrong = apply(raw, va, trial)
        require(wrong != target, "shift")
        controls.append([p, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
        for other in options.get(dest, []):
            if other == dest:
                continue
            trial[i][3] = other
            wrong = apply(raw, va, trial)
            require(wrong != target, "alternate")
            alternatives.append([va, p, other, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
    build = dict(fields=fields, symbol=name, controls=controls, control_offset=controls[0][0],
                 control_sha256=controls[0][1])
    prior = dict(id=row["id"], start=va, end=end, target_length=len(raw), target_body_sha256=digest(target),
                 source=src, evidence=row["evidence"], status="length mismatch")
    item = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image), offset=0,
                unlinked_sha256=digest(raw), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)),
                id=row["id"], status="upgrade", prior_sha256=digest(previous), prior=prior,
                component=row["component"], dependency=row["dependency"])
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, iterator=negative,
                  source_sha256=digest(raw), records=[item], alternatives=alternatives,
                  code_bytes=len(image), code_sha256=digest(image))
    return {"iterator-negative.bin": it_raw, "unlinked-code.bin": raw, "linked-code.bin": image,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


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
