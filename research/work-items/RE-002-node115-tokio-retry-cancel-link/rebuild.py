"""Rebuild the 292-byte listener cancellation and place all ten ET_REL fields."""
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
PINS = {BASE+"RE-012-node115-listen-bind/rebuilt.hex": "63ae4af57a13375a5a7480945b3df3d48562808ebb8a87ed231b9506b9a59f5c"}
WINDOWS = "a6aa4b6efa53d70cf629a8ba74226b83a9ba2d3e2b3e504eb39425d776624bc1"
TRACES = {"delay": "34e772574c28b9202dcb790d4ba0ee774ded683ff928d83a35f79e11ddf87b44",
          "runtime": "5992e5860bb10a0ce4ff18126570d8d8695323a0f44016ad270cc3913390701f"}


def compiler(directory):
    versions = set()
    for obj in sorted(directory.glob("listen_bind-*.listen_bind.*.rcgu.o")):
        payload = obj.read_bytes()
        if b"AsyncSleepRetry" not in payload:
            continue
        elf = ELFFile(io.BytesIO(payload))
        require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object type")
        secs = list(elf.iter_sections())
        for i, sec in enumerate(secs):
            if not sec.name.startswith(".text._ZN4core3ptr539drop_in_place") or "AsyncSleepRetry" not in sec.name:
                continue
            if sec["sh_size"] != 292:
                continue
            table, = [r for r in secs if r["sh_type"] == "SHT_RELA" and r["sh_info"] == i]
            syms = secs[table["sh_link"]]
            fn, = [x for x in syms.iter_symbols() if x["st_info"]["type"] == "STT_FUNC" and x["st_shndx"] == i]
            raw = sec.data()
            require(fn["st_size"] == len(raw) and fn["st_value"] == 0, "section span")
            refs = []
            for rel in table.iter_relocations():
                q, kind, add = rel["r_offset"], rel["r_info_type"], rel["r_addend"]
                sym = syms.get_symbol(rel["r_info_sym"])
                name = sym.name or secs[sym["st_shndx"]].name.removeprefix(".text.")
                require(kind in (4, 9) and add == -4 and raw[q:q+4] == bytes(4), "relocation")
                refs.append((q, kind, name, add))
            names = [r[2] for r in refs]
            require(len(names) == 10 and names[0] != names[2] and all("9drop_slow" in names[i] for i in (0, 2)),
                    "distinct Arc drops")
            require("io..error..Error" in names[1] and "tokio..runtime..Timer" in names[3] == names[5],
                    "local drops")
            require(names[4] == names[8] == "_rjem_sdallocx" and "panic_in_cleanup" in names[6] == names[7]
                    and names[9] == "_Unwind_Resume", "cleanup names")
            refs = tuple((q, kind, name.split("17h")[0], add) for q, kind, name, add in refs)
            versions.add((raw, fn.name.split("17h")[0], refs))
            print(obj.name, "section", i, "object", digest(payload), "code", digest(raw))
    require(len(versions) == 1, "expected one cancellation specialization")
    return next(iter(versions))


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

    raw, name, refs = compiler(args.target_dir)
    va = 0x2ab0370
    row = old[va]
    end, fde = frames[va]
    require(len(raw) == end-va == 292 and end == row["end"], "extent")
    src = row["source"]
    body = bytes.fromhex(checked(args.input_root/src["path"], PINS[src["path"]]).decode())
    previous = body[src["offset"]:src["offset"]+src["length"]]
    require(len(previous) == 287 and digest(previous) == src["body_sha256"], "previous negative")

    def trace(group, addr):
        path = HERE.parent/("RE-002-node115-tokio-"+group+"-drops-link")/"linked-comparison.json"
        report = json.loads(checked(path, TRACES[group]))
        rec, = [r for r in report["records"] if r["start"] == addr]
        require(addr != va and report["target_sha256"] == TARGET and frames[addr][0] == rec["end"]
                and rec["sha256"] == digest(read(addr)), "exact witness")
        for p, kind, _, dest, add in rec["builds"][0]["fields"]:
            require(add == -4 and pc(read(addr), addr, p) == dest, "witness operand")
        return rec

    neighbor = trace("delay", 0x2c96930)
    require(neighbor["unlinked_sha256"] == digest(previous), "same previous section")
    remote = trace("runtime", 0x2ca0790)
    local = trace("runtime", 0x2abc7e0)
    timer = local["start"]
    error, = [u for u, w in old.items() if va < u < timer and "io..error..Error" in w["label"]]
    require(digest(read(error)) == old[error]["source"]["body_sha256"] == old[error]["target_body_sha256"]
            and len(read(error)) == 209, "error helper")
    sibling = neighbor["builds"][0]["fields"]
    first, remote_error, second, remote_timer, dealloc, _, abort, _, _, unwind = [r[3] for r in sibling]
    require(remote_timer == remote["start"] and old[remote_error]["label"] == old[error]["label"], "binding roles")
    timer_fields = {q: d for q, _, _, d, _ in local["builds"][0]["fields"]}
    require([timer_fields[q] for q in (38, 55, 126, 132)] == [first, second, unwind, abort], "timer roles")
    places = [first, error, second, timer, dealloc, timer, abort, abort, dealloc, unwind]
    options = {first: [second], second: [first], error: [remote_error], timer: [remote_timer],
               abort: [dealloc], dealloc: [abort]}
    fields = []
    for ref, prev, dst in zip(refs, sibling, places, strict=True):
        p, k, label, a = ref
        orig, kind, _, _, add = prev
        require(p == orig+(5 if orig >= 271 else 0) and k == kind and a == add, "sibling schema")
        fields.append([p, k, label, dst, a])
    image = apply(raw, va, fields)
    target = read(va)
    require(image == target and digest(image) == row["target_body_sha256"], "unmasked mismatch")
    alternatives, controls = [], []
    for i, (p, k, _, dest, a) in enumerate(fields):
        trial = [r.copy() for r in fields]
        trial[i][3] += 8
        wrong = apply(raw, va, trial)
        require(wrong != target, "shift")
        controls.append([p, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
        for other in options.get(dest, []):
            trial[i][3] = other
            wrong = apply(raw, va, trial)
            require(wrong != target, "alternate")
            alternatives.append([va, p, other, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
    build = dict(fields=fields, symbol=name, controls=controls, control_offset=controls[0][0],
                 control_sha256=controls[0][1])
    prior = dict(id=row["id"], start=va, end=end, target_length=len(raw), target_body_sha256=digest(target),
                 source=src, evidence=row["evidence"], status="length mismatch")
    item = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image), offset=0,
                unlinked_sha256=digest(raw), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)),
                id=row["id"], status="upgrade", prior_sha256=digest(previous), prior=prior,
                component=row["component"], dependency=row["dependency"])
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, traces=TRACES,
                  source_sha256=digest(raw), records=[item], alternatives=alternatives,
                  code_bytes=len(image), code_sha256=digest(image))
    return {"unlinked-code.bin": raw, "linked-code.bin": image,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--input-root", type=Path, default=Path("."))
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
