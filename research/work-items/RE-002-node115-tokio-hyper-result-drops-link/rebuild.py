"""Resolve ThinLTO Hyper result and error drops."""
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
W2 = BASE+"RE-002-node115-thinlto-wave2-census/"
STD = BASE+"RE-002-node115-thinlto-std-vendor-census/"
EXT = BASE+"RE-002-node115-thinlto-external-slots-link/"
PINS = {
    W2+"bodies.bin": "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf",
    W2+"census.json": "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    STD+"bodies.bin": "85aeee11cc9588a5fc032b1957de1b2c9dd851722cbb7318a50bf91ede521b74",
    STD+"census.json": "422963cb59ad7cf883aaa834cf1ba20e9ee13719cc46ad61abbf4e92c8bd05c5",
    EXT+"linked-code.bin": "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43",
    EXT+"linked-comparison.json": "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51",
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


    jobs = {0x2e6e040: (STD, 235), 0x2e6e280: (STD, 236), 0x2e87c80: (W2, 469), 0x2e89790: (STD, 270)}
    held = set(jobs)
    def ref(u, p):
        require(u not in held, "held-out source")
        return pc(read(u), u, p)

    unwind, panic = [ref(0x2e8d930, p) for p in (101, 107)]
    free = ref(0x2e8f350, 104)
    require(dynamic[free] == 0x635de30 and dynamic[panic] == 0x1680cab and
            unwind == ref(0x2e8f350, 202), "common cleanup")
    result, upgraded = [ref(u, 67) for u in [0x2e6dfc0, 0x2e87110]]
    require([result, upgraded] == [ref(u, 97) for u in [0x2e6dfc0, 0x2e87110]]
            == [ref(u, 186) for u in [0x2e6fa60, 0x2e8ba00]], "upgrade callers")
    simple, extended = [], []
    other = ref(0x2e6ede0, 111)
    require(other == ref(0x2e6ede0, 211) and dynamic[other] == 0x2e6f370, "error slot")
    for u, (end, _) in sorted(frames.items()):
        if u in held or not 0x2e60000 < u < 0x2ea0000:
            continue
        n = end-u
        if n == 130 and [ref(u, p) for p in (67, 118, 126)] == [free, free, unwind]:
            simple.append(u)
        if n == 217 and [ref(u, p) for p in (83, 117, 176, 199, 207, 213)] == [
                free, other, free, other, unwind, panic]:
            extended.append(u)

    def preceding(u):
        hit, = [v for v in simple if v+144 == u]
        return hit

    # The adjacent Error and Result share a compiler module suffix. The
    # intervening pair of 217-byte and 130-byte helpers recurs at 0x2e6fb70.
    short = preceding(result)
    wide, = [v for v in extended if v+224 == short]
    error = wide-208
    require(error in held and frames[error][0] == wide and ref(0x2e6f8d0, 86)
            == ref(0x2e6f8d0, 169) == 0x2e6fb70 in extended and 0x2e6fb70+224 in simple,
            "error family")
    response = ref(0x2e895b0, 147)
    responses = [response, 0x2e87ab0]
    requests = []
    for parent in responses:
        require(len(read(parent)) == 128, "response")
        common = [ref(parent, p) for p in (9, 26, 59, 92, 104)]
        request, = [v for v, (end, _) in frames.items() if v not in held and end-v == 391
                    and [ref(v, p) for p in (159, 179, 215, 346, 361)] == common]
        requests.append(request)

    roles = {
        error: [free, wide, free, free, wide, panic, free, unwind],
        result: [free, error, free, unwind, short, unwind, panic],
        upgraded: [free, free, free, free, unwind, preceding(upgraded), unwind, panic],
        0x2e89790: [response, free, free, requests[0], free, free, requests[0], unwind, panic]}
    require(set(roles) == held, "families")
    options = {v: g for g in [simple, extended, [error, 0x2e6f8d0],
                              responses+requests, [free, panic, unwind]] for v in g}
    uses = dict(simple=simple, extended=extended, responses=responses, requests=requests)
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+"census.json"
        orig = files[table]["records"][index]
        require(orig["start"] == va and orig["end"] == end and
                "drop_in_place" in orig["symbol"], "source")
        raw = files[group+"bodies.bin"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r["kind"], None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        pending = {x["offset"] for x in lookup(row["relocations"])}
        placed = [field for field in fields if field[0] not in pending]
        require(apply(raw, va, placed) == prior, "prior placements")
        pos = row["relocations"]["pointer"][1]
        ext = files[EXT+"linked-comparison.json"]["records"][pos]
        require(ext["wave"] == ("wave2" if group == W2 else "std-vendor") and ext["index"] == index and ext["start"] == va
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
