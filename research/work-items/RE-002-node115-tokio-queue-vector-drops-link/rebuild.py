"""Resolve dispatch tables and futures queue drops."""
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
W5 = BASE+"RE-002-node115-rust-vendor-wave5-census/"
W3 = BASE+"RE-002-node115-zforks-wave3-byte-matches/"
SP = BASE+"RE-002-i3929-sysroot-peer-relocations/"
VP = BASE+"RE-002-i3929-zforks-vendor-peer-relocations/"
PINS = {
    W5+"bodies.bin": "6352e6ad579913d9402b7f79eebe22c5ee6f2807ac0524ce14d03781ea74e86f",
    W5+"census.json": "8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2",
    W3+"bodies.bin": "3ebd0d9095d56529d7eddadf38029a54098c26e16466f09032d1a17c5594dc88",
    W3+"records.json": "1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6",
    SP+"placed.bin": "726a67be4bd60ad5f189a067fea384d4afcb0c18f06b0328f5a7bff3e14311e3",
    SP+"comparison.json": "a28d8e8225c223c0c84f83a40906ad17836644bc1e657a8603c4d4689a9efda0",
    SP+"rejected.bin": "ab58ec3f9e63de7d8a7cda078d1256165b9ee7bb05e83c6b56da9344a3358b0d",
    VP+"placed.bin": "c3654b413fa3725d7cc2b8e00801cb52b057da7e9928f3b03d20b10aa630dbf1",
    VP+"comparison.json": "93db59eddb1a06583631af54d9af4df4acae04b42a423f2e86a489810d8c8e7a",
    VP+"rejected.bin": "bba660a15cd74ec671f7d47e2e733d3f133529bea888dc79a32cb80b84e62776",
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


    jobs = {0x153e080: (W5, 7), 0x5b4b0a0: (W5, 267), 0x2e699c0: (W3, 143), 0x2e9a0c0: (W3, 155)}
    peers = {0x5b4b0a0: (SP, 412, 0x153e080), 0x2e9a0c0: (VP, 281, 0x2e699c0)}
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


    free, cleanup = [relative(a) for a in (0x635de30, 0x1680cab)]
    unwind = ref(exact(0x2e8f350), 202)
    vector = sorted(u for u, (src, _) in jobs.items() if src == W5)
    queues = sorted(held-set(vector))
    roles, tables, helpers, wrappers, satellites = {}, [], [], [], []
    # Relative dispatch tables point to four local blocks. Disjoint 90-byte
    # wrappers establish which case labels use each block and which pair recur.
    for u, (anchor, offset) in zip(vector, [(0x1537b90, 37), (0x5b11980, 31)], strict=True):
        helper = ref(anchor, offset)
        require(len(read(helper)) == 333 and ref(helper, 33) == ref(helper, 297) == free, "helper")
        wrapper, = [v for v, (end, _) in frames.items() if end-v == 90 and v not in held
                    and ref(v, 37) == helper and ref(v, 64) == free]
        satellite = ref(wrapper, 19)
        require(ref(anchor, offset-18)+28 == satellite, "consecutive dispatch tables")
        cases = [satellite+t-wrapper for t in struct.unpack_from("<7i", literals, satellite-start)]
        require(cases == [41, 32, 5, 32, 5, 5, 68], "cleanup cases")
        layout = {41: 137, 32: 123, 5: 80, 68: 48}
        dest = [u+layout[t] for t in cases]
        table, = [addr for addr in range(start, start+len(literals)-27, 4)
                  if addr+struct.unpack_from("<i", literals, addr-start)[0] == dest[0] and
                  [addr+t for t in struct.unpack_from("<7i", literals, addr-start)] == dest]
        roles[u] = [table, free, helper, wrapper, unwind, cleanup]
        tables.append(table)
        satellites.append(satellite)
        helpers.append(helper)
        wrappers.append(wrapper)

    # For each queue use both the receiver ending just before it and nearby
    # Queue::pop_spin. Their data references select one of several slots for each Arc.
    receivers, spins, slots, aliases = [], [], [], []
    for u in queues:
        receiver = u-736
        require(len(read(receiver)) == 735 and "Receiver" in old[receiver]["label"], "receiver")
        spin = max(addr for addr, (end, _) in frames.items() if addr < u and end-addr == 264
                   and "pop_spin" in old.get(addr, {}).get("label", ""))
        slot = ref(spin, 123)
        require(slot == ref(spin, 246) == ref(receiver, 277) == ref(receiver, 711), "queue Arc")
        require("drop_slow" in old[dynamic[slot]]["label"], "Arc")
        siblings = [p for p in dynamic if dynamic[p] == dynamic[slot] and p != slot]
        roles[u] = [free, slot, free, unwind]
        receivers.append(receiver)
        spins.append(spin)
        slots.append(slot)
        aliases.extend(siblings)
    options = {v: group for group in [tables+satellites, helpers+wrappers, slots+aliases,
                                       [free, cleanup, unwind]] for v in group}
    uses = dict(tables=tables, wrappers=wrappers, helpers=helpers, satellites=satellites,
                receivers=receivers, spins=spins, slots=slots, aliases=aliases)
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+("records.json" if group == W3 else "census.json")
        key = "records"
        orig = files[table][key][index]
        require(orig["start"] == va and orig["end"] == end and
                "4drop" in orig["symbol"], "source")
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
            peer_group, peer_index, other = peers[va]
            peer = files[peer_group+"comparison.json"]["records"][peer_index]
            q = peer["rejected_offset"]
            rejected = files[peer_group+"rejected.bin"][q:q+len(raw)]
            require(peer["start"] == va and peer["peer"] == other and peer["unlinked_sha256"] == digest(raw)
                    and digest(rejected) == peer["trial_sha256"] and rejected != image, "rejected peer")
            trial_fields = [x.copy() for x in fields]
            for x, y in zip(trial_fields, roles[other], strict=True):
                x[3] = y
            require(peer["destinations"] == roles[other] and apply(raw, va, trial_fields) == rejected
                    and peer["source_body_sha256"] == digest(prior), "earlier trial")
            item["peer_rejection"] = dict(path=peer_group+"rejected.bin", offset=q, length=len(raw),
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
