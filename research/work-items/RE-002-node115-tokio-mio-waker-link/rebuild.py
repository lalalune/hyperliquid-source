"""Place Mio calls and Rust I/O error dispatch from compiler sections."""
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
PINS = {
    "research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin":
        "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43",
    "research/work-items/RE-002-node115-thinlto-std-vendor-census/bodies.bin":
        "85aeee11cc9588a5fc032b1957de1b2c9dd851722cbb7318a50bf91ede521b74",
    "research/work-items/RE-002-node115-thinlto-std-vendor-census/census.json":
        "422963cb59ad7cf883aaa834cf1ba20e9ee13719cc46ad61abbf4e92c8bd05c5",
    "research/work-items/RE-002-node115-vendor-census/bodies.bin":
        "44ebbe7b8ba45093ba63061bbb02101bd894c46ca818a00d378e0177e9bbb80c",
    "research/work-items/RE-002-node115-vendor-census/census.json":
        "cf08908c4648115c71f5e323737047eb7ee0f0e5dc1a80ba7e33d9ec88c66f94",
    "research/work-items/RE-012-accept4-source-115/comparison/candidate-body.bin":
        "16e7761cc9ee57dbdb14d889f69585727f7c3d32146be340cca1158a6df6a6a5",
    "research/work-items/RE-002-node115-thinlto-external-slots-link/linked-comparison.json":
        "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51",
}
WINDOWS = "a6aa4b6efa53d70cf629a8ba74226b83a9ba2d3e2b3e504eb39425d776624bc1"


def compiler(directory):
    choices = set()
    for obj in sorted(directory.glob("greetings-*.mio-*.rcgu.o")):
        blob = obj.read_bytes()
        if b"5Error4kind" not in blob:
            continue
        elf = ELFFile(io.BytesIO(blob))
        secs = list(elf.iter_sections())
        for i, s in enumerate(secs):
            if not s.name.startswith(".text.") or "5Error4kind" not in s.name or s["sh_size"] != 192:
                continue
            text, = [t for t in secs if t["sh_type"] == "SHT_RELA" and t["sh_info"] == i]
            syms = secs[text["sh_link"]]
            fn, = [x for x in syms.iter_symbols() if x["st_info"]["type"] == "STT_FUNC" and x["st_shndx"] == i]
            require(fn["st_size"] == 192 and fn["st_value"] == 0, "Error::kind extent")
            refs = tuple((r["r_offset"], r["r_info_type"], r["r_addend"]) for r in text.iter_relocations())
            j, = {syms.get_symbol(r["r_info_sym"])["st_shndx"] for r in text.iter_relocations()}
            table, = [t for t in secs if t["sh_type"] == "SHT_RELA" and t["sh_info"] == j]
            offsets = []
            for r in table.iter_relocations():
                require(r["r_info_type"] == 2 and r["r_offset"] == 4*len(offsets), "table layout")
                require(syms.get_symbol(r["r_info_sym"])["st_shndx"] == i, "branch into method")
                offsets.append(r["r_addend"])
            require(len(offsets) == 126 and secs[j].data() == bytes(504), "unlinked tables")
            require(refs == ((8, 2, -4), (44, 2, 12)), "LEAs")
            choices.add((s.data(), fn.name.split(".llvm.")[0], refs, tuple(offsets)))
    result, = choices
    return result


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
    files = {}
    for key, value in PINS.items():
        blob = checked(args.input_root/key, value)
        files[key] = json.loads(blob) if key.endswith(".json") else blob

    def payload(src, n):
        raw = files[src["path"]][src["offset"]:src["offset"]+n]
        require(len(raw) == n and digest(raw) == src["body_sha256"], "prior source")
        return raw

    def lookup(ref):
        obj = files[ref["path"]]
        for key in ref["pointer"]:
            obj = obj[key]
        return obj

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
    section, name, refs, addends = compiler(args.target_dir)
    addresses = {}
    table_checks = []
    for q in range(0, len(literals)-504+1, 4):
        first = struct.unpack_from("<i", literals, q)[0]
        address = q+start
        u = address+first-addends[0]
        if u not in frames or frames[u][0]-u != 192:
            continue
        expected = b"".join(struct.pack("<i", u+a-address-4*i) for i, a in enumerate(addends))
        if literals[q:q+504] == expected:
            require(u not in addresses, "duplicate placement")
            addresses[u] = address
            table_checks.append([u, address, digest(expected)])
    require(len(addresses) == 9, "table count")
    tables = sorted(addresses.values())
    compiler_spec = dict(symbol=name, refs=refs, addends=addends, tables=table_checks)
    jobs = {}
    for va, address in addresses.items():
        fields = [[p, k, None, address, a] for p, k, a in refs]
        if va in old:
            require(digest(apply(section, va, fields)) == old[va]["target_body_sha256"]
                    == old[va]["source"]["body_sha256"], "already exact")
            continue
        jobs[va] = (section, name, fields, [tables, tables], None)

    def literal(text):
        require(literals.count(text) == 1, "unique literal")
        return start+literals.index(text)

    def slot(tag):
        p, = got[tag]
        return p

    def relative(u):
        p, = [p for p, addr in dynamic.items() if addr == u]
        return p

    def io_drop(u):
        r = old[u]
        require("io..error..Error" in r["label"] and digest(read(u)) == r["source"]["body_sha256"]
                == r["target_body_sha256"], "error helper")
        return u

    check = literal(b"fd != -1")
    path = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/os/unix/net/stream.rs"
    location = relative(literal(path))
    require(struct.unpack_from("<QII", data, location-8192+8) == (len(path), 707, 61), "fd location")
    expect, abort = relative(0x1680bd0), relative(0x1680cab)
    unwind = pc(read(0x5cef850), 0x5cef850, 126)
    earlier = max(x for x in addresses if x < 0x475aea0)
    require(frames[earlier][0] == 0x475aea0, "neighbor")
    following = io_drop(0x475af80)
    preceding = io_drop(0x475b210)
    require((frames[0x475aea0][0]+15) & ~15 == following and
            (frames[preceding][0]+15) & ~15 == 0x475b2e0, "aligned helpers")
    routines = {
        0x475aea0: ["write", "__errno_location", earlier, "read", earlier, following, 0x475aea0, following,
                     following, following, unwind, abort],
        0x475b050: ["accept4", "__errno_location", "close"],
        0x475b160: ["socketpair", "__errno_location", check, location, expect, check, location,
                     expect, "close", unwind],
        0x475b2e0: ["socket", "__errno_location", "connect", "__errno_location", preceding, "close", "close", unwind],
        0x475b3f0: ["socket", "setsockopt", "__errno_location", "bind", "listen", "__errno_location", "close"],
    }
    pool = {earlier: sorted(addresses), following: [following, preceding], preceding: [following, preceding]}
    for va, roles in routines.items():
        prior = old[va]
        unlinked = prior["prior_candidate"] if va == 0x475aea0 else prior
        raw = payload(unlinked["source"], prior["end"]-va)
        fields, options = [], []
        for ref, tag in zip(lookup(unlinked["relocations"]), roles, strict=True):
            p, k, a = ref["offset"], ref["kind"], ref["addend"]
            require(k in (2, 4, 9) and a == -4 and ref["width"] == 4, "compiler relocation")
            dst = slot(tag) if isinstance(tag, str) else tag
            fields.append([p, k, None, dst, a])
            options.append(pool.get(dst, []))
        jobs[va] = raw, unlinked["label"], fields, options, unlinked

    packed, records, alternatives = bytearray(), [], []
    for va, (raw, symbol, fields, options, unlinked) in sorted(jobs.items()):
        image = apply(raw, va, fields)
        end, fde = frames[va]
        target = read(va)
        require(image == target, "unmasked mismatch "+hex(va))
        controls = []
        for i, (p, k, _, dest, a) in enumerate(fields):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([p, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
            for other in options[i]:
                if other == dest:
                    continue
                trial[i][3] = other
                wrong = apply(raw, va, trial)
                require(wrong != target, "alternate")
                alternatives.append([va, p, other, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
        build = dict(fields=fields, symbol=symbol, controls=controls, control_offset=controls[0][0],
                     control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image),
                    offset=len(packed), unlinked_sha256=digest(raw),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)))
        if unlinked:
            row = old[va]
            build.update(source=unlinked["source"], relocations=unlinked["relocations"])
            previous = payload(row["source"], len(raw))
            require(row["target_body_sha256"] == digest(image), "old site")
            info.update(id=row["id"], status="upgrade", prior_sha256=digest(previous),
                        component=row["component"], dependency=row["dependency"])
            if va == 0x475aea0:
                pending = lookup(row["relocations"])
                offsets = {ref["offset"] for ref in pending}
                prior_fields = [x for x in fields if x[0] not in offsets]
                require(len(prior_fields) == 5 and apply(raw, va, prior_fields) == previous, "prior placements")
                info.update(prior_fields=prior_fields, prior_source=row["source"])
            else:
                require(raw == previous, "previous unlinked")
            if va == 0x475b050:
                rejected = row["prior_candidate"]
                require(len(payload(rejected["source"], 239)) != len(raw), "accept length failure")
                info["earlier_negative"] = rejected
        else:
            info.update(id="node115-tokio-mio-waker-"+format(va, "x"), status="new", component="foundation",
                        dependency="rust-std")
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, compiler=compiler_spec,
                  source_sha256=digest(section), records=records, alternatives=alternatives,
                  code_bytes=len(packed), code_sha256=digest(packed))
    return {"unlinked-code.bin": section, "linked-code.bin": packed,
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
