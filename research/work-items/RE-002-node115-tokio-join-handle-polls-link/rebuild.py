"""Resolve Tokio JoinHandle poll methods."""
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
            loads = {bytes.fromhex("488b2d"): bytes.fromhex("48c7c5"),
                     bytes.fromhex("4c8b3d"): bytes.fromhex("49c7c7")}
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
PINS = {
    W5+"bodies.bin": "6352e6ad579913d9402b7f79eebe22c5ee6f2807ac0524ce14d03781ea74e86f",
    W5+"census.json": "8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2",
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


    jobs = {u: (W5, j) for u, j in [(0x16074f0, 23), (0x2e4aae0, 172), (0x2e4adb0, 173),
                                      (0x2e4b280, 174), (0x2e917a0, 180)]}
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


    callers = [(0x15eccb0, 510), (0x2b41b70, 2770), (0x2b41b70, 1417),
               (0x2b41b70, 3418), (0x2e86b00, 14)]
    require([ref(u, p) for u, p in callers] == sorted(held), "callers")
    require(ref(0x2a91280, 325) == ref(0x2c7fa40, 325) == 0x2e4adb0, "shared caller")
    peer = 0x14e1e90
    context, = {struct.unpack_from("<i", read(u), p)[0] for u, p in
                ((peer, 23), (0x1606fd0, 36), (0x2e91590, 24))}
    require(context < 0, "TLS")
    register, defer, restore, cleanup = [relative(a) for a in (0x5ca0d20, 0x5cf3b90, 0x5cf2ff0, 0x1680cab)]
    shared = exact(0x5cdf410)
    loc, unwind = ref(peer, 359), ref(peer, 479)
    require([ref(peer, p) for p in (88, 365, 425, 434, 471, 485)] ==
            [register, defer, shared, register, restore, cleanup], "shared context")
    require(data[dynamic[loc]:dynamic[loc]+96].split(b"\0")[0].endswith(b"tokio/src/task/coop/mod.rs"), "coop")
    arcs = [relative(0x5ce8da0), relative(0x5ce86d0)]
    deallocate = relative(0x635de30)
    destructors = []
    polls = {n: [] for n in (149, 162, 167, 194)}
    for u, (end, _) in sorted(frames.items()):
        if u in held:
            continue
        n = end-u
        if n == 71 and [ref(u, p) for p in (35, 52, 67)] == arcs+[cleanup]:
            destructors.append(u)
        if n in polls and ref(u, n-4) == unwind and ref(u, n-12) == deallocate:
            if ref(u, 79 if n == 194 else 92) == deallocate:
                polls[n].append(u)
    require(len(destructors) == 7 and [len(g) for g in polls.values()] == [2, 1, 1, 2], "families")
    adjacent, = {ref(u, p) for u, p in [(0x2e4a980, 76), (0x2e4ac30, 87), (0x2e4af00, 72),
                                       (0x2e4b110, 72), (0x2e4b3d0, 81)]}
    local = [ref(peer, 70)]+[exact(adjacent)]*3+[min(destructors, key=lambda d: abs(d-0x2e86b00))]
    require(set(local).issubset(destructors) and len(set(local)) == 3, "TLS groups")
    fatal = ref(local[4], 59)
    message = ref(fatal, 4)
    require(data[message:message+60].startswith(b"fatal runtime error: thread local panicked on drop"), "TLS abort")
    first, last = map(exact, polls[149])
    direct, = polls[162]
    indirect, = polls[167]
    require(ref(direct, 105) == ref(0x2d275d0, 304) == ref(0x2e04380, 15) and read(direct)[104] == 0xe9, "tail drop")
    require(read(indirect)[96:99] == bytes.fromhex("4885db") and read(indirect)[112:114] == bytes.fromhex("ff20"), "null test")
    dns = ref(0x2e91590, 154)
    require(dns in polls[194] and ref(0x2e8eff0, 16) == dns and ref(dns, 137) == ref(0x2e8eef0, 44), "DNS")
    drops = [first, direct, indirect, last, dns]
    roles = {}
    for i, va in enumerate(sorted(held)):
        roles[va] = [context, local[i], register]+([context] if i < 4 else [])+[
            shared, register, loc, defer, restore, drops[i], unwind, cleanup]
    options = {v: group for group in [destructors, sum(polls.values(), []),
                                       [register, defer, restore, cleanup, deallocate]+arcs] for v in group}
    uses = dict(callers=callers, destructors=destructors, drops=drops, families=polls,
                context=context, peer=peer, local=local, fatal=fatal)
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
                "join..JoinHandle" in orig["symbol"], "source")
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
