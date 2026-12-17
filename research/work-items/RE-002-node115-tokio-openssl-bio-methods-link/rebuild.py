"""Resolve TCP BIO construction for two Tokio stream instantiations."""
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


    jobs = {0x14e2c70: (TLS, 9), 0x17425d0: (TLS, 97)}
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


    meth, wr, rd, put, ctl, crt, dtor, new, set_data, init, free_meth, get_data, close, strlen = [
        slot for name in ("BIO_meth_new", "BIO_meth_set_write", "BIO_meth_set_read", "BIO_meth_set_puts",
                          "BIO_meth_set_ctrl", "BIO_meth_set_create", "BIO_meth_set_destroy", "BIO_new",
                          "BIO_set_data", "BIO_set_init", "BIO_meth_free", "BIO_get_data", "close", "strlen")
        for slot in got[name]]
    unwind = ref(exact(0x5cef850), 126)
    panic = relative(0x1680cab)
    free, alloc, oom = relative(0x635de30), relative(0x6355830), relative(0x141e251)
    stack, create = relative(0x5bad380), relative(0x5badd60)
    name, = [start+m.start() for m in re.finditer(b"rust\\0", literals)]

    def find(sizes, fields):
        return sorted(u for u, (end, _) in frames.items() if u not in held and end-u in sizes
                      and all(ref(u, p) == a for p, a in fields.items()))

    puts = find([39], {15: strlen})
    writes = [ref(u, 35) for u in puts]
    reads = find([469, 470], {29: got["BIO_clear_flags"][0], 38: get_data, 108: exact(0x5cdfa50)})
    ctrl = find([279], {15: get_data, 73: relative(0x1680e60)})
    destroy = find([153], {14: get_data, 46: free, 57: set_data, 68: init})
    require(len(puts) == len(ctrl) == len(destroy) == len(reads) == 3, "callback families")
    require(writes == find([402, 403], {35: get_data, 72: exact(0x5cdfc90)}), "writes")
    require([ref(0x2a0cee0, p) for p in (33, 41, 60, 69, 84, 93, 108, 117, 132, 141, 156, 165, 180, 189)] ==
            [name, meth, writes[2], wr, reads[2], rd, puts[2], put, ctrl[2], ctl, create, crt, destroy[2], dtor],
            "third BIO layout")
    require([ref(0x14ce260, 26), ref(0x16d5590, 26)] == sorted(held), "callers")
    states = [ref(u, 30) for u in destroy[:2]]
    drops = find([62], {31: free, 50: free, 58: unwind})
    boxes = [u for u in drops if ref(u, 8) in states]
    require([ref(u, 8) for u in boxes] == states, "boxed cleanup")
    streams = [exact(0x14d6020), exact(0x1741400)]
    polls = [exact(ref(s, 8)) for s in streams]
    regs = [exact(ref(s, 37)) for s in streams]
    roles = {}
    for i, va in enumerate(sorted(held)):
        state, poll, reg = states[i], polls[i], regs[i]
        require([ref(state, p) for p in (9, 23, 31)] == [poll, close, reg], "TCP drops")
        marker = ref(ctrl[i], 55)
        require(marker == ref(reads[i], 231+i) == ref(writes[i], 184+i) and
                data[marker:marker+41] == b"assertion failed: !self.context.is_null()", "context cluster")
        roles[va] = [name, meth, writes[i], wr, reads[i], rd, puts[i], put, ctrl[i], ctl, create, crt, destroy[i],
                     dtor, stack, stack, poll, close, reg]+[stack]*5+[
                         free_meth, alloc, new, set_data, init, stack, state, free, free_meth, oom,
                         free, free_meth, unwind, boxes[i], close, reg, panic, free_meth, streams[i], unwind,
                         panic, state, free_meth, unwind, panic]
    groups = [puts, writes, reads, ctrl, destroy, polls, regs, states, boxes, streams,
              [wr, rd, put, ctl, crt, dtor], [stack, alloc, free, oom], [free_meth, new, set_data, init]]
    options = {v: group for group in groups for v in group}
    uses = dict(puts=puts, writes=writes, reads=reads, ctrl=ctrl, destroy=destroy, boxes=boxes,
                drops=states, streams=streams, registration=regs, poll=polls)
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
                "openssl3ssl3bio3new" in orig["symbol"], "source")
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
