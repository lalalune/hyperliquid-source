"""Resolve Hyper H2Upgraded asynchronous writes and Tokio codec construction."""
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
PEER = BASE+"RE-002-i3929-zforks-vendor-peer-relocations/"
W4 = BASE+"RE-002-node115-thinlto-wave4-census/"
W6 = BASE+"RE-002-node115-rust-vendor-wave6-census/"
PINS = {
    WAVE+"bodies.bin": "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf",
    WAVE+"census.json": "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    EXT+"linked-code.bin": "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43",
    EXT+"linked-comparison.json": "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51",
    FORK+"bodies.bin": "e8bc008b237e460c55ceb2bc267d551ef5c7a3a46fd85473585c985d03c689a7",
    FORK+"records.json": "72094a52fcf49e02bef297354f3cf132e1f03f40e9fd32e7c8c4d3e53e34c94c",
    PEER+"placed.bin": "c3654b413fa3725d7cc2b8e00801cb52b057da7e9928f3b03d20b10aa630dbf1",
    PEER+"comparison.json": "93db59eddb1a06583631af54d9af4df4acae04b42a423f2e86a489810d8c8e7a",
    PEER+"rejected.bin": "bba660a15cd74ec671f7d47e2e733d3f133529bea888dc79a32cb80b84e62776",
    W4+"bodies.bin": "2c1b3154a658b8c0714ff25b8cdcb61c2d884e5d325396919cedf9dbd2924b16",
    W4+"census.json": "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4",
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


    jobs = {0x14e3ee0: (WAVE, 39), 0x175e0f0: (WAVE, 247), 0x16e4bc0: (WAVE, 226),
            0x14e41e0: (FORK, 16), 0x175e3f0: (FORK, 140), 0x2a1b4e0: (W6, 91),
            0x2a1b7f0: (W6, 92), 0x2a1bb00: (W4, 512), 0x2a1bc50: (W4, 513)}
    peers = {0x175e3f0: (72, 0x14e41e0), 0x2a1b7f0: (201, 0x2a1b4e0)}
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


    alloc, fail, oom = relative(0x6355830), relative(0x141e251), relative(0x141e264)
    panic, mul, index_fail = relative(0x1680cab), relative(0x1681dc0), relative(0x16817e0)
    unwind = ref(exact(0x5cef850), 126)
    copy, = got["memcpy"]
    err_a, err_b = ref(0x2a1a210, 913), ref(0x2a1a210, 1001)
    require(dynamic[err_a] == 0x2e940e0 and err_a != err_b, "I/O errors")
    def location(path, line, column):
        return sorted(u for u, v in dynamic.items() if start <= v < start+len(literals)
                      and data[v:v+len(path)] == path and
                      struct.unpack_from("<QII", data, u-8192+8) == (len(path), line, column))

    source = b"z_forks/hyper-fork/src/proto/h2/mod.rs"
    vendor = b"/home/ubuntu/hl/code_Mainnet/z_vendor/"
    sites = location(source, 356, 28)
    require(len(sites) == 3, "Hyper fork locations")
    upstream, = location(vendor+b"hyper/src/proto/h2/mod.rs", 357, 28)
    codec, = location(vendor+b"tokio-util/src/codec/length_delimited.rs", 1047, 49)
    cleanup = ref(0x16e67d0, 13)
    require(frames[cleanup][0]-cleanup == 145, "codec drop")
    roles = {0x16e4bc0: [copy, copy, alloc, copy, codec, mul, oom, cleanup, panic, cleanup, unwind, panic]}
    callers = [(0x14e4320, 131, 327, 53, 506), (0x175e530, 136, 330, 53, 458),
               (0x2a1bda0, 131, 327, 53, 506), (0x2a1c6b0, 129, 455, 49, 399)]
    roots = [0x14e3ee0, 0x175e0f0, 0x2a1b4e0, 0x2a1b7f0]
    exits = [0x14e41e0, 0x175e3f0, 0x2a1bb00, 0x2a1bc50]
    errors = [err_a, err_a, err_a, err_b]
    services = []
    for i, (main, finish) in enumerate(zip(roots, exits, strict=True)):
        u, *positions = callers[i]
        reserve, poll, reset, send = [ref(u, p) for p in positions]
        for method, needle in zip([reserve, poll, reset, send],
                                  ["reserve_capacity", "poll_capacity", "poll_reset", "send_data"], strict=True):
            require(needle in old[method]["label"], "stream ref")
        drop = [0x14d4f60, 0x1757c30, 0x29eca70, 0x29eca70][i]
        require("std..io..error..Error" in old[drop]["label"], "error cleanup")
        on_fail, = [v for v, (end, _) in frames.items() if end-v == 62 and v not in held and ref(v, 58) == drop]
        site = (sites+[upstream])[i]
        error = errors[i]
        if i == 1:
            prefix = [reserve, poll, alloc, fail, copy, send, error, drop, drop, reset, error, drop]
        else:
            prefix = [reserve, poll, reset, alloc, fail, error, copy, send, error, drop, drop, drop]
        roles[main] = prefix+[site, index_fail, on_fail, unwind, panic]
        roles[finish] = [send, error, drop, reset, error]
        services.append([reserve, poll, reset, send, drop, on_fail])
    groups = [sites+[upstream, codec], [err_a, err_b], [alloc, fail, oom, panic, mul, index_fail]]
    groups.extend(sorted(set(column)) for column in zip(*services, strict=True))
    options = {x: group for group in groups for x in group}
    uses = dict(callers=callers, services=services, locations=sites+[upstream, codec], codec_drop=cleanup)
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
                ("H2Upgraded" in orig["symbol"] or "7Builder8new_read" in orig["symbol"]), "source")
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
