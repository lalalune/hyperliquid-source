"""Link Tokio TCP registration, cancellation and vectored poll bodies."""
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
EXT = BASE+"RE-002-node115-thinlto-external-slots-link/"
WAVE = BASE+"RE-002-node115-thinlto-wave2-census/"
VENDOR = BASE+"RE-002-node115-vendor-census/"
CLIENT = BASE+"RE-012-node115-tcp-client/"
PINS = {
    EXT+"linked-code.bin": "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43",
    EXT+"linked-comparison.json": "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51",
    WAVE+"bodies.bin": "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf",
    WAVE+"census.json": "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    VENDOR+"bodies.bin": "44ebbe7b8ba45093ba63061bbb02101bd894c46ca818a00d378e0177e9bbb80c",
    VENDOR+"census.json": "cf08908c4648115c71f5e323737047eb7ee0f0e5dc1a80ba7e33d9ec88c66f94",
    CLIENT+"rebuilt.hex": "1546dafabd4ccddae3787da740dcf38bc13a7d9ecb3c3550224ed694a7af9dc8",
    CLIENT+"records.json": "6a2d96c0cc97477860f7aa0c78434d742f2b3e1ad5a22213b932707f28df691b",
}
WINDOWS = "28b2349eacc3bb7e6a586f3d73f4754e32847bf55dc3407606ceae54dd29a47f"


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

    poll, write, cancel = 0x2b13800, 0x2e4bf40, 0x5a5be00
    held = {poll, write, cancel}

    def ref(u, p):
        require(u not in held, "held-out source")
        return pc(read(u), u, p)

    def exact(u):
        require(u not in held and digest(read(u)) == old[u]["target_body_sha256"]
                == old[u]["source"]["body_sha256"], "helper "+hex(u))
        return u

    def slot(tag):
        addr, = got[tag]
        return addr

    resolver = old[poll]["relocations"]
    previous_rec = files[resolver["path"]]["records"][resolver["pointer"][1]]
    require(previous_rec["wave"] == "wave2" and previous_rec["start"] == poll, "wave")
    orig = files[WAVE+"census.json"]["records"][previous_rec["index"]]
    require(orig["start"] == poll and orig["symbol"] in old[poll]["label"], "wave body")
    raw_poll = files[WAVE+"bodies.bin"][orig["source_offset"]:orig["source_offset"]+orig["end"]-poll]
    require(digest(raw_poll) == orig["source_body_sha256"] == previous_rec["unlinked_sha256"], "unlinked")
    # Success, completed panic, poisoned panic, and resumed poll blocks in
    # the compiler section. Identify the table using all relative entries.
    offsets = [38, 423, 410, 131]
    require([raw_poll[q:q+3] for q in offsets] == [bytes.fromhex(x) for x in
            ["4989d4", "488d3d", "488d3d", "488b73"]], "dispatch blocks")
    tables = []
    for q in range(0, len(literals)-15, 4):
        if struct.unpack_from("<i", literals, q)[0]+start+q != poll+offsets[0]:
            continue
        if all(start+q+struct.unpack_from("<i", literals, q+4*i)[0] == poll+off for i, off in enumerate(offsets)):
            tables.append(start+q)
    jump, = tables

    relro = elf.get_section_by_name(".data.rel.ro")
    bias = relro["sh_addr"]-relro["sh_offset"]

    def location(ptr):
        path = dynamic[ptr]
        n, line, column = struct.unpack_from("<QII", data, ptr-bias+8)
        return literals[path-start:path-start+n], line, column

    def peers(ptr):
        return sorted(k for k, path in dynamic.items() if path == dynamic[ptr] and location(k) == location(ptr))

    entry = ref(0x2afae20, 1753)
    require(entry == ref(0x2afae20, 1773) == ref(0x15b0630, 404), "registration origin")
    require(location(entry)[0].endswith(b"/tokio/src/net/tcp/stream.rs") and location(entry)[1:] == (164, 18),
            "location")
    poll_err = peers(ref(0x2afae20, 2723))
    complete = peers(ref(0x15b0630, 869))
    require(len(poll_err) == 8 and len(complete) == 5, "duplicate locations")
    require(location(poll_err[0])[0].endswith(b"/tokio/src/io/poll_evented.rs")
            and location(poll_err[0])[1:] == (302, 26), "poll locus")
    require(location(complete[0]) == (location(entry)[0], 144, 92), "completion locus")
    # Exclude all candidate FDEs. Each of these location families has
    # exactly one member with no other RIP-relative LEA user.
    lea = re.compile(rb"[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
    uses = {u: [] for u in poll_err+complete}
    for u in sorted(frames):
        if u in held:
            continue
        program = read(u)
        for match in lea.finditer(program):
            q = match.end()
            if q+4 > len(program):
                continue
            address = pc(program, u, q)
            if address in uses:
                uses[address].append([u, q])
    first, = [p for p in poll_err if not uses[p]]
    second, = [p for p in complete if not uses[p]]
    require(second+24 == ref(0x2b782e0, 392) and second+48 == ref(0x2b782e0, 460), "stream locations")
    stream = exact(ref(0x2afae20, 3120))
    require(stream == ref(0x2b782e0, 1411), "stream companion")
    event, registration = [exact(ref(stream, offset)) for offset in (8, 37)]
    require(event == ref(0x2afae20, 1944) == ref(0x2b782e0, 1094)
            and registration == ref(0x2afae20, 1969) == ref(0x2b782e0, 1119), "stream helpers")
    other_event = exact(ref(exact(0x5a4fb20), 8))
    other_registration = exact(ref(0x5a4fb20, 37))
    require(other_event == ref(exact(0x5a50650), 8) == ref(0x5a5e290, 6314)
            and other_registration == ref(0x5a50650, 30) == ref(0x5a5e290, 6339), "cancellation helpers")
    current = ref(0x2afae20, 1759)
    new = exact(ref(0x2afae20, 1799))
    ready = ref(0x15b0630, 534)
    require(current == ref(0x15b0630, 410) and new == ref(0x15b0630, 447)
            and ready == ref(0x16f5e80, 538), "registration shape")
    exact(dynamic[current])
    exact(dynamic[ready])
    poison, done = ref(0x2b782e0, 496), ref(0x2b782e0, 398)
    require(poison == ref(0x2b782e0, 481) and done == ref(0x2b782e0, 466), "paired panics")
    polling = exact(ref(0x15ceb30, 81))
    require(polling == ref(0x1708c00, 81) == ref(0x2cece20, 81) and "Registration7poll_io" in old[polling]["label"],
            "poll_io")
    close = slot("close")
    unwind = ref(0x5cef850, 126)
    abort = ref(0x5a4fb20, 76)
    pending = {25: jump, 47: entry, 53: current, 67: entry, 90: new, 182: ready, 328: event,
               356: registration, 398: first, 413: second, 419: poison, 426: second, 432: done,
               472: registration, 525: stream}
    options = {first: poll_err, second: complete, poison: [done], done: [poison],
               event: [other_event], other_event: [event], registration: [other_registration],
               other_registration: [registration], polling: [dynamic[ready]], current: [ready], ready: [current]}
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        placed = []
        if va == poll:
            raw, refs, name = raw_poll, orig["relocations"], orig["symbol"]
            require({x["offset"] for x in lookup(resolver)} == set(pending), "pending schema")
            placed = [[x["offset"], x["kind"], None, pc(prior, va, x["offset"]), x["addend"]]
                      for x in refs if x["offset"] in previous_rec["placed"]]
            require(len(placed) == 12 and apply(raw, va, placed) == prior, "twelve previous placements")
            choices = {x[0]: x[3] for x in placed} | pending
        else:
            raw = prior
            refs = lookup(row["relocations"])
            name = row["label"]
            choices = {27: polling} if va == write else {24: other_event, 38: close, 53: other_registration,
                       69: close, 94: close, 102: other_registration, 110: unwind, 116: abort}
        require(len(refs) == len(choices), "coverage")
        fields = [[r["offset"], r["kind"], None, choices[r["offset"]], r["addend"]] for r in refs]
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
        if va == poll:
            build.update(source=dict(path=WAVE+"bodies.bin", offset=orig["source_offset"], encoding="binary",
                                     body_sha256=digest(raw)),
                         relocations=dict(path=WAVE+"census.json",
                                          pointer=["records", previous_rec["index"], "relocations"]))
        else:
            build.update(source=row["source"], relocations=row["relocations"])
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
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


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
