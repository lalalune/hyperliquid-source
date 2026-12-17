"""Resolve tokio-native-tls connector and stream drops."""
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
WAVE = BASE+"RE-002-node115-thinlto-wave2-census/"
EXT = BASE+"RE-002-node115-thinlto-external-slots-link/"
FORK = BASE+"RE-002-node115-zforks-thinlto-byte-matches/"
PINS = {
    WAVE+"bodies.bin": "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf",
    WAVE+"census.json": "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    EXT+"linked-code.bin": "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43",
    EXT+"linked-comparison.json": "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51",
    FORK+"bodies.bin": "e8bc008b237e460c55ceb2bc267d551ef5c7a3a46fd85473585c985d03c689a7",
    FORK+"records.json": "72094a52fcf49e02bef297354f3cf132e1f03f40e9fd32e7c8c4d3e53e34c94c",
}
WINDOWS = "96dfe3606ca62ea4962b784e4812200adeb31e4777ca4884f72d1f2d759c8229"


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
        files[key] = json.loads(blob) if key.endswith(".json") else bytes.fromhex(blob.decode()) if key.endswith(".hex") else blob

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


    jobs = {0x14d41f0: (WAVE, 36), 0x15dca90: (WAVE, 83), 0x16dced0: (FORK, 91)}
    held = set(jobs)
    def ref(u, p):
        require(u not in held, "held-out source")
        return pc(read(u), u, p)

    def exact(u):
        require(u not in held and digest(read(u)) == old[u]["target_body_sha256"]
                == old[u]["source"]["body_sha256"], "helper "+hex(u))
        return u

    def relative(addr):
        exact(addr)
        hit, = [p for p, v in dynamic.items() if v == addr]
        return hit


    close, = got["close"]
    free = relative(0x635de30)
    panic = relative(0x1680cab)
    unwind = ref(exact(0x5cef850), 126)
    a, b, c = 0x14d4870, 0x15d09e0, 0x16d82c0
    methods = [exact(ref(a, 56)), exact(ref(b, 940)), exact(ref(c, 841))]
    regs = [exact(ref(a, 81)), exact(ref(b, 965)), exact(ref(c, 866))]
    for i, (u, pos, cleanup) in enumerate([(a, 73, 213), (b, 957, 2543), (c, 858, 1754)]):
        require(ref(u, pos) == close and ref(u, cleanup) == regs[i] and
                "PollEvented" in old[methods[i]]["label"] and "registration..Registration" in old[regs[i]]["label"],
                "TCP stream paths")
    require(methods[0] == methods[1] and methods[0] != methods[2] and len(set(regs)) == 3, "layout groups")
    io_err = exact(ref(0x14d3cc0, 58))
    require(io_err == ref(0x14d4470, 50) and "std..io..error..Error" in old[io_err]["label"], "I/O error")
    hyper = exact(0x14d3f10)
    require("hyper..error..ErrorImpl" in old[hyper]["label"] and hyper < min(held) < io_err, "same cleanup cluster")
    handshakes = [ref(b, 1848), ref(c, 1209)]
    require(handshakes == [ref(b, 2639), ref(c, 1781)] and
            all("MidHandshake" in old[u]["label"] for u in handshakes), "handshake drops")
    require([ref(b, 1889), ref(c, 1277)] == [0x15dca90, 0x16dced0], "adjacent cleanup")
    require([ref(b, 2805), ref(c, 2055)] == [unwind]*2 and [ref(b, 2811), ref(c, 2061)] == [panic]*2,
            "unwind paths")
    roles = {0x14d41f0: [methods[0], close, regs[0], io_err, free, free, unwind,
                         close, regs[0], io_err, hyper, unwind, panic, panic]}
    for i, va in enumerate([0x15dca90, 0x16dced0], 1):
        stream = [methods[i], close, regs[i]]
        tail = [close, regs[i]]
        cleanup = [unwind, panic] if i == 1 else [panic, unwind]
        roles[va] = [handshakes[i-1]]+stream*2+tail+cleanup+tail+[unwind, panic]
    groups = [sorted(set(methods)), regs, handshakes+[hyper, io_err], [close, free, panic, unwind]]
    options = {v: group for group in groups for v in group}
    uses = dict(methods=methods, registrations=regs, handshakes=handshakes, io_err=io_err, hyper=hyper)
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+("records.json" if group == FORK else "census.json")
        orig = files[table]["records"][index]
        require(orig["start"] == va and orig["end"] == end and
                "tokio_native_tls.." in orig["symbol"] and "drop_in_place" in orig["symbol"], "source")
        raw = files[group+"bodies.bin"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r["kind"], None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        pending = {x["offset"] for x in lookup(row["relocations"])}
        placed = [field for field in fields if field[0] not in pending]
        require(apply(raw, va, placed) == prior, "prior placements")
        if group == WAVE:
            pos = row["relocations"]["pointer"][1]
            ext = files[EXT+"linked-comparison.json"]["records"][pos]
            require(ext["wave"] == "wave2" and ext["index"] == index and ext["start"] == va
                    and ext["placed"] == [f[0] for f in placed], "wave lineage")
        name = orig["symbol"]
        image = apply(raw, va, fields)
        target = read(va)
        require(image == target and digest(image) == row["target_body_sha256"], "unmasked "+hex(va))
        controls = []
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
        build.update(source=dict(path=group+"bodies.bin", offset=orig["source_offset"], encoding="binary",
                                 body_sha256=digest(raw)),
                     relocations=dict(path=table, pointer=["records", index, "relocations"]))
        item = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image),
                    offset=len(packed), unlinked_sha256=digest(raw),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)),
                    previous_equal_bytes=sum(a == b for a, b in zip(prior, image)),
                    id=row["id"], status="upgrade", prior_sha256=digest(prior),
                    component=row["component"], dependency=row["dependency"])
        if placed:
            item.update(prior_fields=placed, prior_source=row["source"])
        records.append(item)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, records=records,
                  uses=uses, alternatives=alternatives, code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--input-root", type=Path, default=Path("."))
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
