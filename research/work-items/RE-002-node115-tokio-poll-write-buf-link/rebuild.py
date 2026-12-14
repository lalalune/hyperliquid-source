"""Resolve six Tokio-util poll_write_buf compiler specializations."""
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
FORK = BASE+"RE-002-node115-zforks-wave3-byte-matches/"
PEER = BASE+"RE-002-i3929-zforks-vendor-peer-relocations/"
PINS = {
    EXT+"linked-code.bin": "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43",
    EXT+"linked-comparison.json": "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51",
    WAVE+"bodies.bin": "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf",
    WAVE+"census.json": "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    FORK+"bodies.bin": "3ebd0d9095d56529d7eddadf38029a54098c26e16466f09032d1a17c5594dc88",
    FORK+"records.json": "1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6",
    PEER+"placed.bin": "c3654b413fa3725d7cc2b8e00801cb52b057da7e9928f3b03d20b10aa630dbf1",
    PEER+"comparison.json": "93db59eddb1a06583631af54d9af4df4acae04b42a423f2e86a489810d8c8e7a",
    PEER+"rejected.bin": "bba660a15cd74ec671f7d47e2e733d3f133529bea888dc79a32cb80b84e62776",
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


    jobs = {0x1756310: (FORK, 73), 0x1756470: (WAVE, 245), 0x2cf8720: (FORK, 130),
            0x2cf8990: (FORK, 131), 0x2cf8af0: (WAVE, 429), 0x2cf8c10: (WAVE, 430)}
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

    poll = exact(ref(0x1708c00, 81))
    require(poll == ref(0x2cece20, 81) == ref(0x15ceb30, 81), "poll_io")
    tls_a, tls_b = [ref(u, 110) for u in (0x1708c00, 0x2cece20)]
    require(tls_a == ref(0x175ee90, 33) and tls_b == ref(0x2e4c5d0, 33), "stream adapters")
    adv_a, adv_b = [ref(u, 474) for u in (0x16fb0e0, 0x2cd5350)]
    require(adv_a == ref(0x16fb500, 516) and adv_b == ref(0x2cd5770, 516), "advance pair")

    def preceding(advance):
        require("Prioritized" in old[advance]["label"] and frames[advance][0]-advance == 230, "advance")
        addr = max(u for u in frames if u < advance)
        require("Prioritized" in old[addr]["label"] and frames[addr][0]-addr == 636, "chunks")
        return exact(addr)

    chunks_a, chunks_b = [preceding(advance) for advance in (adv_a, adv_b)]
    bounds = relative(0x16817e0)
    overflow = relative(0x1681da0)
    panic = relative(0x161dc50)
    relro = elf.get_section_by_name(".data.rel.ro")
    bias = relro["sh_addr"]-relro["sh_offset"]

    def location(ptr):
        path = dynamic[ptr]
        n, line, column = struct.unpack_from("<QII", data, ptr-bias+8)
        return literals[path-start:path-start+n], line, column

    def peers(ptr):
        return sorted(k for k, path in dynamic.items() if path == dynamic[ptr] and location(k) == location(ptr))


    indexes = peers(ref(0x14e7a00, 3421))
    chains = peers(ref(0x14e7a00, 97))
    buffers = peers(ref(0x14e7a00, 3520))
    require(len(indexes) == len(chains) == 3 and len(buffers) == 9, "location families")
    for group, suffix, line, column in [
        (indexes, b"/tokio-util/src/util/poll_buf.rs", 137, 50),
        (chains, b"/bytes/src/buf/chain.rs", 168, 9),
        (buffers, b"/bytes/src/buf/buf_impl.rs", 2956, 27),
    ]:
        file, l, c = location(group[0])
        require(file.endswith(suffix) and (l, c) == (line, column), "Rust location")
    lea = re.compile(rb"[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
    uses = {u: [] for u in indexes+chains+buffers}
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

    index_a, index_b = [x for x in indexes if not uses[x]]
    chain_a, chain_b = [x for x in chains if not uses[x]]
    free = [x for x in buffers if not uses[x]]
    buf_a = min(free, key=lambda x: abs(x-chain_a))
    buf_b = min(free, key=lambda x: abs(x-chain_b))
    plain_b, = [x for x in free if x not in (buf_a, buf_b)]
    require(buf_a < buf_b < plain_b, "buffer location order")
    roles = {
        0x1756310: [tls_a, poll, panic, buf_a, overflow],
        0x1756470: [chunks_a, poll, tls_a, tls_a, adv_a, index_a, bounds, chain_a, overflow, buf_a, overflow],
        0x2cf8720: [chunks_b, poll, tls_b, adv_b, index_b, bounds, chain_b, overflow, buf_b, overflow],
        0x2cf8990: [tls_b, poll, panic, plain_b, overflow],
        0x2cf8af0: [poll, panic, plain_b, overflow],
        0x2cf8c10: [chunks_b, poll, adv_b, index_b, bounds, chain_b, overflow, buf_b, overflow],
    }
    groups = [indexes, chains, buffers, [tls_a, tls_b], [adv_a, adv_b], [chunks_a, chunks_b],
              [bounds, overflow, panic]]
    options = {x: group for group in groups for x in group}
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+("records.json" if group == FORK else "census.json")
        orig = files[table]["records"][index]
        require(orig["start"] == va and orig["end"] == end and "poll_write_buf" in orig["symbol"], "source")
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
        if va == 0x2cf8990:
            peer = files[PEER+"comparison.json"]["records"][232]
            q = peer["rejected_offset"]
            rejected = files[PEER+"rejected.bin"][q:q+len(raw)]
            require(peer["start"] == va and peer["peer"] == 0x1756310 and peer["unlinked_sha256"] == digest(raw)
                    and digest(rejected) == peer["trial_sha256"] and rejected != image, "rejected peer")
            item["peer_rejection"] = dict(path=PEER+"rejected.bin", offset=q, length=len(raw),
                                          body_sha256=digest(rejected))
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
