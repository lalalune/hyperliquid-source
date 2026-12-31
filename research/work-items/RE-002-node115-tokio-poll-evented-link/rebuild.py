"""Recreate all 25 ET_REL fields of the archived PollEvented drop specialization."""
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
PINS = {BASE+"RE-012-node115-tcp-stream-polls/rebuilt.hex": "fa42e2b38d2a57fe1300595f36099d6488ccaf747082ad7821a1b8498a3a317e"}
WINDOWS = "a6aa4b6efa53d70cf629a8ba74226b83a9ba2d3e2b3e504eb39425d776624bc1"
WAKER = "2d979a628a631409b229dabfe381bcdd0397c1c40a857057d0ff321a10c29773"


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

    manifest = json.loads(checked(HERE/"compiler.json", "d868c3b6823d0c06b9501011c51954a6e27a443e69cda7aeb92fded03d139056"))
    raw = checked(HERE/"unlinked-code.bin", manifest["sha256"])
    va = 0x4781080
    row = old[va]
    end, fde = frames[va]
    require(len(raw) == end-va == 571 and row["end"] == end, "extent")
    src = row["source"]
    body = bytes.fromhex(checked(args.input_root/src["path"], PINS[src["path"]]).decode())
    previous = body[src["offset"]:src["offset"]+src["length"]]
    require(len(previous) == 312 and digest(previous) == src["body_sha256"], "previous negative")

    def slot(tag):
        p, = got[tag]
        return p

    linkage = elf.get_section_by_name(".got")

    def relative(u):
        p, = [p for p, addr in dynamic.items() if addr == u
              and linkage["sh_addr"] <= p < linkage["sh_addr"]+linkage["sh_size"]]
        return p

    def helper(u, label):
        w = old[u]
        require(u != va and label in w["label"] and digest(read(u)) == w["source"]["body_sha256"]
                == w["target_body_sha256"], "helper "+hex(u))
        return u

    def literal(p, prefix):
        asset = manifest["assets"][str(p)]
        address, = [start+m.start() for m in re.finditer(re.escape(prefix), literals)
                    if digest(literals[m.start():m.start()+asset["length"]]) == asset["literal_sha256"]]
        return address

    relro = elf.get_section_by_name(".data.rel.ro")
    bias = relro["sh_addr"]-relro["sh_offset"]
    storage = {k: v for k, v in dynamic.items()
               if relro["sh_addr"] <= k <= relro["sh_addr"]+relro["sh_size"]-24}

    def location(p):
        asset = manifest["assets"][str(p)]
        hits = []
        for addr, path in storage.items():
            if not start <= path < start+len(literals):
                continue
            length, line, col = struct.unpack_from("<QII", data, addr-bias+8)
            if 0 < length < 1024 and (line, col) == (asset["line"], asset["column"]):
                name = literals[path-start:path-start+length]
                if name.endswith(asset["suffix"].encode()):
                    hits.append(addr)
        result, = hits
        return result

    waker = json.loads(checked(HERE.parent/"RE-002-node115-tokio-mio-waker-link/linked-comparison.json", WAKER))
    wake, = [r["start"] for r in waker["records"] if r["start"] == 0x475aea0 and r["sha256"] == digest(read(r["start"]))]
    asset = manifest["assets"]["274"]
    fmt = helper(0x5ca5610, "Debug3fmt")
    driver = location(281)
    tables = sorted(k for k, v in storage.items() if dynamic.get(k+24) == fmt
                    and struct.unpack_from("<QQ", data, k-bias+8) == (asset["size"], asset["alignment"]))
    table = min(tables, key=lambda k: abs(k-driver))
    require(len(tables) == 32 and sum(abs(k-driver) == abs(table-driver) for k in tables) == 1,
            "nearest compatible Debug table")
    virtual = helper(dynamic[table], "io..error..Error")
    local = helper(max(u for u, w in old.items() if u < va and "io..error..Error" in w["label"]
                       and w["end"]-u == 206 and w["target_body_sha256"] == w["source"]["body_sha256"]),
                   "io..error..Error")
    witnesses = [(0x15444d0, 981, 1040, 1199), (0x1544990, 276, 308, 342)]
    lock, = {pc(read(u), u, q) for u, q, _, _ in witnesses}
    unlock, = {pc(read(u), u, q) for u, _, a, b in witnesses for q in (a, b)}
    require(unlock == relative(helper(0x5bb5650, "unlock_slow")) and dynamic[lock] in frames, "mutex pair")
    resume = pc(read(0x5cef850), 0x5cef850, 126)
    abort = relative(helper(0x1680cab, "panic_in_cleanup"))
    grow = helper(0x5ce6fb0, "grow_one")
    aliases = sorted(k for k, v in dynamic.items() if v == grow)
    require(len(aliases) == 5 and aliases[0] == slot("epoll_ctl")+8, "adjacent grow alias")
    places = {
        93: slot("epoll_ctl"), 103: slot("__errno_location"), 186: aliases[0],
        250: wake, 267: literal(267, b"failed to wake"), 274: table, 281: driver,
        297: relative(helper(0x1680c30, "unwrap_failed")), 336: local, 358: slot("close"),
        365: literal(365, b"A Tokio 1.x context was found"), 372: location(372),
        383: relative(helper(0x1680bd0, "expect_failed")), 400: lock, 417: unlock, 434: unlock,
        456: relative(helper(0x5ce88e0, "drop_slow")), 487: unlock, 498: abort, 516: virtual,
        534: local, 542: abort, 548: abort, 559: slot("close"), 567: resume,
    }
    fields = [[p, k, None, places[p], a] for p, k, a in manifest["refs"]]
    require(len(fields) == len(places) == 25 and local != virtual, "fields")
    image = apply(raw, va, fields)
    target = read(va)
    require(image == target and digest(image) == row["target_body_sha256"], "unmasked mismatch")
    alternatives, controls = [], []
    groups = [(93, 103, 358), (186, 456), (267, 365), (281, 372), (297, 383, 498), (336, 516), (400, 417)]
    for i, (p, k, _, dest, a) in enumerate(fields):
        trial = [r.copy() for r in fields]
        trial[i][3] += 8
        wrong = apply(raw, va, trial)
        require(wrong != target, "shift")
        controls.append([p, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
        if p == 186:
            for other in aliases[1:]:
                trial[i][3] = other
                wrong = apply(raw, va, trial)
                require(wrong != target, "alternate grow alias")
                alternatives.append([va, p, other, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
        for g in groups:
            if dest not in {places[x] for x in g}:
                continue
            for q in g:
                other = places[q]
                if other == dest:
                    continue
                trial[i][3] = other
                wrong = apply(raw, va, trial)
                require(wrong != target, "alternate")
                alternatives.append([va, p, other, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
    coupled = []
    for k in tables:
        if k == table:
            continue
        trial = [r.copy() for r in fields]
        for field in trial:
            if field[0] == 274:
                field[3] = k
            if field[0] == asset["drop_field"]:
                field[3] = dynamic[k]
        wrong = apply(raw, va, trial)
        require(wrong != target, "alternate vtable")
        coupled.append([k, dynamic[k], digest(wrong), sum(x != y for x, y in zip(wrong, image))])
    build = dict(fields=fields, symbol=manifest["symbol"], controls=controls, control_offset=controls[0][0],
                 control_sha256=controls[0][1])
    prior = dict(id=row["id"], start=va, end=end, target_length=len(raw), target_body_sha256=digest(target),
                 source=src, evidence=row["evidence"], status="length mismatch")
    item = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image), offset=0,
                unlinked_sha256=digest(raw), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)),
                id=row["id"], status="upgrade", prior_sha256=digest(previous), prior=prior,
                component=row["component"], dependency=row["dependency"])
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, waker_sha256=WAKER,
                  coupled=coupled, mutex_witnesses=witnesses, compiler=manifest, source_sha256=digest(raw),
                  records=[item], alternatives=alternatives, code_bytes=len(image), code_sha256=digest(image))
    return {"linked-code.bin": image,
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
