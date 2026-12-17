"""Resolve OpenSSL Ssl::connect for three Tokio runtime instantiations."""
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
TLS = BASE+"RE-002-node115-rust-tls-runtime-census/"
PINS = {
    TLS+"bodies.bin": "f57fe8e3333867a792fe5666d5bb345e4fa867e9fdcbfb8c084fbf728375e5dc",
    TLS+"census.json": "ccda589f038e871131cd0f7f37080eefa53fd8a476fd876477ec6aea4c50b1d9",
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


    jobs = {0x14ce260: (TLS, 5), 0x16d5590: (TLS, 74), 0x2330280: (TLS, 105)}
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


    set_bio, connect, ssl_free, bio_free = [
        slot for name in ("SSL_set_bio", "SSL_connect", "SSL_free", "BIO_meth_free") for slot in got[name]]
    unwind = ref(exact(0x5cef850), 126)
    fail = relative(0x1680c30)
    bios = [0x14e2c70, 0x17425d0, 0x2a0cee0]
    require([ref(u, 71) for u in (0x14fb520, 0x175d500, 0x2cd83b0)] == sorted(held), "callers")
    require(len({ref(u, p) for u, p in zip(bios, [32, 32, 33], strict=True)}) == 1 and
            [ref(u, p) for u, p in zip(bios, [40, 40, 41], strict=True)] == got["BIO_meth_new"]*3, "BIOs")
    errors = [ref(0x14cdfd0, 48), ref(0x16d5310, 58), ref(0x2330150, 41)]
    require(errors == [ref(0x14cb260, 163), ref(0x16d42e0, 153), ref(0x2330150, 41)] and
            all(ref(v, 82) in got["SSL_get_error"] for v in errors), "error constructors")
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/openssl/src/ssl/mod.rs"
    sites = sorted(u for u, v in dynamic.items() if start <= v < start+len(literals)
                   and data[v:v+len(path)] == path and
                   struct.unpack_from("<QII", data, u-8192+8) == (len(path), 4054, 48))
    require(len(sites) == 3, "location family")
    drops = [exact(0x14c4e50), exact(0x16ce990), exact(0x230adf0)]
    require(all("openssl..error..ErrorStack" in old[u]["label"] for u in drops), "error stack")
    tables = sorted(u for u, v in dynamic.items() if v in drops and u+24 in dynamic
                    and struct.unpack_from("<QQ", data, u-8192+8) == (24, 8))
    chosen = [min(u for u in tables if dynamic[u] == d) for d in drops]
    text = b"called `Result::unwrap()` on an `Err` value"
    messages = [start+m.start() for m in re.finditer(re.escape(text), literals)]
    formatters = [dynamic[u+24] for u in chosen]
    anchors = [ref(u, p) for u, p in zip(formatters, [35, 35, 34], strict=True)]
    selected = [max(s for s in messages if s < a) for a in anchors]
    require(selected[0] == ref(0x14c2c50, 246) and selected[2] == ref(0x22ed1f0, 945),
            "other unwrap callers")
    require(all(0 < a-s < 512 for a, s in zip(anchors, selected, strict=True)), "local text family")
    roles = {}
    for i, va in enumerate(sorted(held)):
        roles[va] = [bios[i], set_bio, connect, errors[i], ssl_free, selected[i], chosen[i], sites[i],
                     fail, ssl_free, bio_free, unwind, drops[i], unwind, ssl_free, unwind]
    options = {v: group for group in [bios, errors, sites, drops, tables,
                                       [set_bio, connect, ssl_free, bio_free]] for v in group}
    for a, s in zip(anchors, selected, strict=True):
        options[s] = sorted(set(selected+[m for m in messages if abs(a-m) < 8192]))
    uses = dict(bios=bios, errors=errors, sites=sites, drops=drops, choices=chosen, tables=tables,
                messages=selected, formatters=formatters, anchors=anchors)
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
                "openssl3ssl3Ssl7connect" in orig["symbol"], "source")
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
