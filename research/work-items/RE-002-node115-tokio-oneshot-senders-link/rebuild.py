"""Resolve Tokio oneshot senders."""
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
W3 = BASE+"RE-002-node115-zforks-wave3-byte-matches/"
TLS = BASE+"RE-002-node115-rust-tls-runtime-census/"
PEER = BASE+"RE-002-i3929-zforks-vendor-peer-relocations/"
W17 = BASE+"RE-002-node115-concrete-crates-wave17-census/"
PINS = {
    W3+"bodies.bin": "3ebd0d9095d56529d7eddadf38029a54098c26e16466f09032d1a17c5594dc88",
    W3+"records.json": "1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6",
    TLS+"bodies.bin": "f57fe8e3333867a792fe5666d5bb345e4fa867e9fdcbfb8c084fbf728375e5dc",
    TLS+"census.json": "ccda589f038e871131cd0f7f37080eefa53fd8a476fd876477ec6aea4c50b1d9",
    PEER+"placed.bin": "c3654b413fa3725d7cc2b8e00801cb52b057da7e9928f3b03d20b10aa630dbf1",
    PEER+"comparison.json": "93db59eddb1a06583631af54d9af4df4acae04b42a423f2e86a489810d8c8e7a",
    PEER+"rejected.bin": "bba660a15cd74ec671f7d47e2e733d3f133529bea888dc79a32cb80b84e62776",
    W17+"bodies.bin": "ccaeea5160e84c1523a59aef7c8f655d1e40a549b8690da4193f4c4884fb540c",
    W17+"census.json": "09ce1577216faf973340848ff1969ed80f149d708b9d63e7ed58b7f9888189a9",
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


    jobs = {0x15fb920: (W3, 51), 0x15fbb90: (TLS, 15), 0x15fbe20: (W17, 48),
            0x2e6e7c0: (W3, 147), 0x2e884f0: (W3, 149), 0x2e88760: (TLS, 144), 0x2e889f0: (W3, 150)}
    peers = {0x2e884f0: (265, 0x15fb920), 0x2e889f0: (266, 0x2e6e7c0)}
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


    callers = [(0x15afd50, 66), (0x15afd50, 195), (0x15d8530, 102), (0x2e70270, 75),
               (0x2e95380, 401), (0x2e95380, 632), (0x2e8c660, 82)]
    require([ref(u, p) for u, p in callers] == sorted(held), "callers")
    free, cleanup, fail = [relative(a) for a in (0x635de30, 0x1680cab, 0x1680c10)]
    unwind = ref(exact(0x2e8f350), 202)
    memcpy, = got["memcpy"]
    first = ref(0x15f2880, 74)
    response = [first, 0x2e87240]
    paired = [0x15eeb70, 0x2e86f50]
    for a, b in zip(response, paired, strict=True):
        require(len(read(a)) == 227 and len(read(b)) == 201 and ref(a, 29) == ref(b, 126), "response pair")
        require(ref(a, 140) == ref(a, 209) and ref(a, 217) == ref(b, 197) == unwind, "response unwind")
    upgraded = [ref(0x2e6dfc0, 67), ref(0x2e87110, 67)]
    require(upgraded == [ref(0x2e6fa60, 186), ref(0x2e8ba00, 186)], "upgrade drops")
    short = ref(0x15ec360, 709)
    require(short == ref(0x15f6cc0, 446), "short drop")
    senders = [0x15f23c0, exact(0x15ef510), short, 0x2e6df30,
               0x2e87330, exact(0x2e87190), 0x2e87080]
    arc = []
    for u in senders:
        n = len(read(u))
        require(n in (142, 167) and [ref(u, n-p) for p in (10, 4)] == [unwind, cleanup], "sender")
        require(ref(u, n-52) == ref(u, n-18), "repeated Arc edge")
        arc.append(ref(u, n-18))
    require(arc[:2] == arc[4:6] == [ref(0x146cf90, 215), ref(0x146cf90, 128)], "Arc slots")
    require([arc[3], arc[6]] == [ref(0x29ed170, 51), ref(0x1471620, 199)], "upgrade slots")
    require(len(set(arc)) == 5 and all("drop_slow" in old[dynamic[u]]["label"] for u in arc), "Arc family")

    def locations(line, col):
        path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/sync/oneshot.rs"
        return sorted(u for u, v in dynamic.items() if start <= v < start+len(literals)
                      and data[v:v+len(path)] == path and
                      struct.unpack_from("<QII", data, u-8192+8) == (len(path), line, col))

    begin, end = locations(623, 39), locations(644, 50)
    require(len(begin) == len(end) == 5 and all(b+24 == e for b, e in zip(begin, end, strict=True)),
            "sender locations")
    drops = [response[0], paired[0], None, upgraded[0], response[1], paired[1], upgraded[1]]
    roles = {}
    for i, u in enumerate(sorted(held)):
        j = [0, 0, 0, 3, 4, 4, 4][i]
        a, d = arc[i], drops[i]
        core = [a, a, a, begin[j], fail, end[j], fail, a, cleanup, a, cleanup]
        tail = [senders[i], unwind, cleanup]
        if i == 2:
            roles[u] = [free]+core+[a, free]+tail
        elif i in (3, 6):
            roles[u] = [d]+core+[a, d]+tail
        else:
            roles[u] = [d, memcpy, a, memcpy]+core[1:]+[memcpy, a, d]+tail
    slots = sorted(set(arc))
    options = {v: group for group in [begin+end, senders, response+paired+upgraded, slots,
                                       [free, cleanup, fail, memcpy]] for v in group}
    uses = dict(callers=callers, senders=senders, drops=drops, arc=arc, begin=begin, end=end)
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+("records.json" if group == W3 else "census.json")
        key = "windows" if group == W17 else "records"
        orig = files[table][key][index]
        if group == W17:
            orig = dict(orig, symbol=orig["source_symbol"], source_offset=orig["source_body_offset"])
        require(orig["start"] == va and orig["end"] == end and
                "7oneshot15Sender" in orig["symbol"], "source")
        raw = files[group+"bodies.bin"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r.get("kind", r.get("type")), None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        pending = {x["offset"] for x in lookup(row["relocations"])}
        placed = [field for field in fields if field[0] not in pending]
        require(apply(raw, va, placed) == prior, "prior placements")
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
                     relocations=dict(path=table, pointer=[key, index, "relocations"]))
        item = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image),
                    offset=len(packed), unlinked_sha256=digest(raw),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)),
                    previous_equal_bytes=sum(a == b for a, b in zip(prior, image)),
                    id=row["id"], status="upgrade", prior_sha256=digest(prior),
                    component=row["component"], dependency=row["dependency"])
        if placed:
            item.update(prior_fields=placed, prior_source=row["source"])
        if va in peers:
            peer_index, other = peers[va]
            peer = files[PEER+"comparison.json"]["records"][peer_index]
            q = peer["rejected_offset"]
            rejected = files[PEER+"rejected.bin"][q:q+len(raw)]
            require(peer["start"] == va and peer["peer"] == other and peer["unlinked_sha256"] == digest(raw)
                    and digest(rejected) == peer["trial_sha256"] and rejected != image, "rejected peer")
            trial_fields = [x.copy() for x in fields]
            for x, y in zip(trial_fields, roles[other], strict=True):
                x[3] = y
            require(peer["destinations"] == roles[other] and apply(raw, va, trial_fields) == rejected
                    and peer["source_body_sha256"] == digest(prior), "earlier trial")
            item["peer_rejection"] = dict(path=PEER+"rejected.bin", offset=q, length=len(raw),
                                          body_sha256=digest(rejected))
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
