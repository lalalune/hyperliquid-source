"""Resolve Tokio task polls."""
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
        struct.pack_into("<i", image, p, dst+add if k == 23 else dst+add-va-p)
    return bytes(image)


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


BASE = "research/work-items/"
H2 = BASE+"RE-002-i3929-http-h2-hyper-tls-census/"
PINS = {
    H2+"bodies.bin": "6f04ad87d502d202d4d65b22274b4fd73e9bd9cef1221cb4a4a6bf51925f3115",
    H2+"census.json": "c4bf59fa426e98b4fca326025eb0c74034412519d3342631cb106dc991f2dd10",
}
WINDOWS = "e3b7c493a099c0cf5600f5f21ea7d473040311eb62330a8b8980fccadca540a6"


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


    target_fdes = files[H2+"census.json"]["records"]
    jobs = {target_fdes[i]["start"]: (H2, i)
            for i in [*range(8, 14), *range(37, 43)]}
    held = set(jobs)

    def ref(u, p):
        require(u not in held, "held-out source")
        return pc(read(u), u, p)

    def resolve(slot):
        u = dynamic[slot]
        if u in held:
            return u
        if len(read(u)) == 5 and read(u)[0] == 0xe9:
            return ref(u, 1)
        return u

    # Follow only vtable slots 0, 1, 2, 3 and 5. Slots 4 and 6 are
    # independently measured slow-drop and shutdown methods.
    tables = {resolve(p): p for p, v in dynamic.items() if v in frames and v not in held
              and frames[v][0]-v == 5 and resolve(p) in held}
    require(tables.keys() == held, "poll thunks")
    peer = 0x2e8e040
    common = ref(peer, 122)
    messages = [ref(peer, p) for p in (595, 602, 613, 620, 627, 638, 645, 652, 663, 670, 677, 688)]
    begin, end, free, free2, unwind, panic = [ref(peer, p) for p in (714, 721, 808, 858, 866, 999)]
    require(free == free2 and dynamic[free] == 0x635de30 and dynamic[panic] == 0x1680cab, "cleanup")
    tls = struct.unpack_from("<i", read(peer), 737)[0]
    require(tls+8 == struct.unpack_from("<i", read(peer), 748)[0], "thread local")
    cleanup = [begin, end, tls, tls]

    def cases(addr):
        return [addr+x+(16 if i >= 4 else 0)
                for i, x in enumerate(struct.unpack_from("<8i", literals, addr-start))]

    def paired(blocks):
        return blocks[2] == blocks[4] and blocks[3] == blocks[6] and blocks[7] == blocks[2]+13

    require(paired(cases(ref(peer, 106))) and ref(peer, 396) == ref(peer, 106)+16, "peer tables")
    heads = {u+target_fdes[i]["relocations"][0]["offset"]+13: u for u, (_, i) in jobs.items()}
    jumps = {}
    for pos in range(0, len(literals)-31, 4):
        addr = start+pos
        u = heads.get(addr+struct.unpack_from("<i", literals, pos)[0])
        if u is not None and paired(blocks := cases(addr)) and all(u <= x < frames[u][0] for x in blocks):
            require(u not in jumps, "duplicate table")
            jumps[u] = addr
    require(jumps.keys() == held, "local dispatch")

    # Match cleanup families by the output-reader's stage destructor
    # and the raw deallocator's first slot, never by a held-out call.
    pairs = {}
    pairs_at = {682: (68, 276), 706: (84, 296), 710: (84, 298)}
    cores = {}
    for v, (limit, _) in sorted(frames.items()):
        if v in held:
            continue
        n = limit-v
        if n in pairs_at:
            task, dealloc = [ref(v, p) for p in pairs_at[n]]
            if dealloc in frames and task in frames and frames[dealloc][0]-dealloc in (373, 379):
                pairs.setdefault((ref(dealloc, 27), ref(dealloc, 48)), []).append((v, task, dealloc))
        if n in (272, 278, 284, 390) and ref(v, n-10) == unwind and ref(v, n-4) == panic:
            direct = ref(v, {272: 188, 278: 191, 284: 195, 390: 259}[n])
            cores.setdefault(direct, []).append(v)
    roles, groups = {}, []
    for u in sorted(held):
        vt = tables[u]
        scheduler, raw_drop, output, release = [resolve(vt+k) for k in (8, 16, 24, 40)]
        require(not held.intersection((scheduler, raw_drop, output, release)), "sibling")
        stage = ref(output, len(read(output))-18)
        require(len(read(stage)) == 169, "stage")
        key = ref(raw_drop, 23 if len(read(raw_drop)) == 230 else 27), ref(stage, 112)
        (pair, task, dealloc), = pairs[key]
        if len(read(task)) == 247:
            inline = ref(task, 109)
            require(inline == ref(task, 198), "task helper")
            core, = cores[inline]
        else:
            core, = cores[task]
        schedule = [ref(scheduler, p) for p in {26: (17, 22), 67: (48, 58)}[len(read(scheduler))]]
        diagnostic = [ref(release, p) for p in (36, 43, 54)]
        require(len(read(release)) == 58 and diagnostic[2] == messages[2], "release")
        addr = jumps[u]
        roles[u] = [addr, common, core, addr, *schedule, *diagnostic, dealloc, task, task, task,
                    pair, task, *messages, *cleanup, free, free, unwind, *cleanup, task, *cleanup, panic]
        groups.append([vt, u, stage, pair, task, dealloc, core, addr, *schedule])
    options = {v: g for g in [[free, unwind, panic, begin, end, common, messages[2]],
                              sorted(set(messages[0::3]+[diagnostic[0]])),
                              sorted(set(messages[1::3]+[diagnostic[1]])), [tls, tls-8, tls+16]] for v in g}
    for col in range(3, 10):
        others = sorted({g[col] for g in groups})
        options.update({v: others for v in others})
    uses = dict(groups=groups, messages=messages)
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
                "4poll17h" in orig["source_symbol"], "source")
        raw = files[group+"bodies.bin"][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r["kind"], None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        pending = {x["offset"] for x in lookup(row["relocations"])}
        placed = [field for field in fields if field[0] not in pending]
        require(apply(raw, va, placed) == prior, "prior placements")
        require(not placed and row["relocations"]["pointer"] == ["records", index, "relocations"], "lineage")
        name = orig["source_symbol"]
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
