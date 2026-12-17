"""Resolve Tokio OneShot receiver polls and drop."""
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
        if k == 22:
            loads = {bytes.fromhex("4c8b2d"): bytes.fromhex("49c7c5")}
            image[p-3:p] = loads[bytes(image[p-3:p])]
            struct.pack_into("<i", image, p, dst)
        else:
            require(k in (2, 4, 9) and add == -4, "pc-relative field")
            struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


BASE = "research/work-items/"
W5 = BASE+"RE-002-node115-rust-vendor-wave5-census/"
W6 = BASE+"RE-002-node115-rust-vendor-wave6-census/"
PINS = {
    W5+"bodies.bin": "6352e6ad579913d9402b7f79eebe22c5ee6f2807ac0524ce14d03781ea74e86f",
    W5+"census.json": "8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2",
    W6+"bodies.bin": "e20e8d7cc8dec390943876cd14f34ab8a83faa695f975d0e18b27e6de4a3442f",
    W6+"census.json": "ddd2349f0fb3032c59eaa9bf945ecc075bdef335e273dc5bf72a75940d999f81",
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


    jobs = {0x1606fd0: (W6, 28), 0x16d5700: (W6, 31),
            0x16d5ad0: (W6, 32), 0x2ce2a40: (W5, 168)}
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


    polls = sorted(held-{0x16d5700})
    callers = [(0x15cf500, 43), (0x16d69d0, 43), (0x2b774d0, 47)]
    require([ref(u, p) for u, p in callers] == polls and ref(0x1730e80, 309) == 0x16d5700, "callers")
    tls, = {struct.unpack_from("<i", read(u), p)[0] for u, p in [(0x14e1e90, 23), (0x2e91590, 24)]}
    register, defer, restore, cleanup, panic = [
        relative(a) for a in (0x5ca0d20, 0x5cf3b90, 0x5cf2ff0, 0x1680cab, 0x1680e80)]
    shared = exact(0x5cdf410)
    loc, unwind = ref(0x14e1e90, 359), ref(0x14e1e90, 479)
    memcpy, = got["memcpy"]
    arc, = {ref(u, p) for u, p in [(0x146cf90, 215), (0x14d44f0, 249), (0x15aad90, 187)]}
    require(dynamic[arc] == 0x2e8a6a0, "Arc")
    local = [ref(0x1607270, 109), ref(0x16d3330, 570), ref(0x2cdc7e0, 70)]
    require(len({ref(u, 35) for u in local}) == len({ref(u, 52) for u in local}) == 1 and
            all(ref(u, 67) == cleanup for u in local), "TLS cleanup")

    def tokens(value):
        return [start+m.start() for m in re.finditer(re.escape(value), literals)]

    msg = tokens(b"called after complete")
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/sync/oneshot.rs"
    sites = sorted(u for u, v in dynamic.items() if start <= v < start+len(literals)
                   and data[v:v+len(path)] == path and
                   struct.unpack_from("<QII", data, u-8192+8) == (len(path), 1291, 13))
    require(len(msg) == len(sites) == 4 and (msg[0], sites[0]) ==
            (ref(0x1607270, 84), ref(0x1607270, 91)), "diagnostics")
    constants = [u for u in tokens(struct.pack("<QQ", 0, 5)) if not u % 16]
    require(len(constants) == 2, "aligned result constants")
    first, = {ref(u, p) for u, p in [(0x15f2880, 74), (0x15aad90, 152), (0x15b4fc0, 152)]}
    second, = {ref(u, p) for u, p in [(0x16cde70, 74), (0x16cd3a0, 128), (0x16cdd30, 152)]}
    require(ref(first, 107) == ref(second, 121), "response drops")
    paths = [ref(0x2b774d0, 274), ref(0x2b774d0, 289)]
    require(paths == [ref(0x2b778f0, p) for p in (274, 289)], "third caller")
    wrappers = sorted(u for u, (end, _) in frames.items() if u not in held and end-u == 30
                      and [ref(u, 20), ref(u, 26)] == paths)
    require(len(wrappers) == 2 and wrappers[1] == ref(0x2c94750, 117), "response pair")
    drops = [first, second, wrappers[0]]
    roles = {0x16d5700: [memcpy, second]}
    for i, va in enumerate(polls):
        roles[va] = [tls, msg[i], sites[i], panic, local[i], register, shared, register, loc, defer,
                     constants[0], memcpy, memcpy, arc, memcpy, drops[i], cleanup, restore, unwind, cleanup]
    options = {v: group for group in [msg, sites, constants, local+[shared], drops+[wrappers[1]],
                                       [memcpy, panic, register, defer, restore, arc, cleanup]] for v in group}
    uses = dict(callers=callers, tls=tls, msg=msg, sites=sites, constants=constants,
                local=local, drops=drops, wrappers=wrappers, paths=paths)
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
                "oneshot..Receiver" in orig["symbol"], "source")
        raw = files[group+"bodies.bin"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r["kind"], None, dest, r["addend"]]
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
