"""Resolve OpenSSL handshakes, connectors and error paths used by Tokio."""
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
W3 = BASE+"RE-002-node115-zforks-wave3-byte-matches/"
PEER = BASE+"RE-002-i3929-zforks-vendor-peer-relocations/"
PINS = {
    WAVE+"bodies.bin": "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf",
    WAVE+"census.json": "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    EXT+"linked-code.bin": "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43",
    EXT+"linked-comparison.json": "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51",
    FORK+"bodies.bin": "e8bc008b237e460c55ceb2bc267d551ef5c7a3a46fd85473585c985d03c689a7",
    FORK+"records.json": "72094a52fcf49e02bef297354f3cf132e1f03f40e9fd32e7c8c4d3e53e34c94c",
    W3+"bodies.bin": "3ebd0d9095d56529d7eddadf38029a54098c26e16466f09032d1a17c5594dc88",
    W3+"records.json": "1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6",
    PEER+"placed.bin": "c3654b413fa3725d7cc2b8e00801cb52b057da7e9928f3b03d20b10aa630dbf1",
    PEER+"comparison.json": "93db59eddb1a06583631af54d9af4df4acae04b42a423f2e86a489810d8c8e7a",
    PEER+"rejected.bin": "bba660a15cd74ec671f7d47e2e733d3f133529bea888dc79a32cb80b84e62776",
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


    jobs = {0x14cdfd0: (WAVE, 35), 0x16cea60: (WAVE, 216), 0x16d4f20: (WAVE, 218),
            0x16d5310: (FORK, 85), 0x14fb520: (W3, 15), 0x175d500: (W3, 74)}
    peers = {0x175d500: (68, 0x14fb520)}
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


    call, ssl_free, bio_free, rbio, bio, get_error, close = [
        slot for name in ("SSL_do_handshake", "SSL_free", "BIO_meth_free", "SSL_get_rbio",
                          "BIO_get_data", "SSL_get_error", "close") for slot in got[name]]
    alloc_free = relative(0x635de30)
    cleanup = relative(0x1680cab)
    unwind = ref(exact(0x5cef850), 126)
    stack, setup = relative(0x5bad380), relative(0x5bac020)
    outer_error = ref(0x14cdba0, 321)
    require([ref(0x14cdba0, p) for p in (27, 36, 82, 115, 140, 149, 184, 247, 256, 310)] ==
            [rbio, bio, get_error, stack, rbio, bio, stack, rbio, bio, alloc_free], "first error")
    require(ref(0x2330020, 293) == outer_error and ref(0x5bbebc0, 3) == outer_error, "outer error slot")
    require(ref(0x2cd83b0, 18) == setup and ref(0x2cd83b0, 71) == 0x2330280, "third configuration")
    roles = {0x16d4f20: [rbio, bio, get_error, stack, rbio, bio, stack, rbio, bio, alloc_free, outer_error]}
    errors = [ref(0x14cdcf0, 163), ref(0x16d5070, 155)]
    io_errors = [exact(ref(0x14cdcf0, 118)), exact(ref(0x16d5070, 458))]
    ssl_errors = [ref(0x15ea120, 164), 0x16cea60]
    stream_drops = [exact(0x14f0b60), exact(0x1758140)]
    connectors = sorted(u for u, row in old.items() if u not in held and "openssl3ssl3Ssl7connect" in row["label"]
                        and row["end"]-u == 355)
    require(len(connectors) == 3 and connectors[2] == ref(0x2cd83b0, 71), "SSL connector family")
    require(errors == [ref(u, 93) for u in connectors[:2]] == [ref(0x15d1880, 69), ref(0x17259c0, 69)],
            "shared error calls")
    require(all("openssl..ssl..error..Error" in old[u]["label"] for u in ssl_errors)
            and all("std..io..error..Error" in old[u]["label"] for u in io_errors), "error drops")
    require(ref(ssl_errors[0], 60) == io_errors[0] and ref(0x16d2e50, 469) == io_errors[1], "I/O error")
    roles[0x16cea60] = [io_errors[1], alloc_free, alloc_free]
    polls, regs = [], []
    for i, (handshake, config) in enumerate([(0x14cdfd0, 0x14fb520), (0x16d5310, 0x175d500)]):
        drop = stream_drops[i]
        poll, reg = exact(ref(drop, 8)), exact(ref(drop, 37))
        require([ref(drop, p) for p in (22, 54, 62, 70, 76)] == [close, close, reg, unwind, cleanup],
                "TCP cleanup")
        require(ref([0x15d1650, 0x17256b0][i], [198, 193][i]) == config and
                ref([0x15d09e0, 0x1725b10][i], [1508, 69][i]) == handshake, "native TLS callers")
        polls.append(poll)
        regs.append(reg)
        roles[config] = [setup, connectors[i], poll, close, reg, close, reg, cleanup, drop, unwind, cleanup]
        roles[handshake] = [call, errors[i], io_errors[i], alloc_free, alloc_free, io_errors[i], alloc_free,
                            alloc_free, ssl_free, bio_free, ssl_errors[i], unwind, cleanup]
    groups = [connectors, errors+[ref(connectors[2], 93)], io_errors+ssl_errors, stream_drops, polls, regs,
              [stack, outer_error, setup], [call, ssl_free, bio_free, rbio, bio, get_error, close],
              [alloc_free, cleanup, unwind]]
    options = {v: group for group in groups for v in group}
    uses = dict(connectors=connectors, errors=errors, io=io_errors, ssl=ssl_errors, drops=stream_drops,
                polls=polls, registrations=regs)
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old[va]
        end, fde = frames[va]
        require(row["end"] == end, "extent")
        prior = payload(row["source"], end-va)
        group, index = jobs[va]
        table = group+("records.json" if group in (FORK, W3) else "census.json")
        orig = files[table]["records"][index]
        require(orig["start"] == va and orig["end"] == end and
                "openssl" in orig["symbol"], "source")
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
