"""Place Tokio timer and retry cancellation across all matching complete #115 FDE sizes."""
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
PINS = {
    BASE+"RE-012-node115-client-deadlines/rebuilt.hex":
        "3a57fd66c186f6ed16c752fe9bb3fa63fbf6f8bf7ccefdc98e5b66523d97044c",
    BASE+"RE-012-node115-listen-bind/rebuilt.hex":
        "63ae4af57a13375a5a7480945b3df3d48562808ebb8a87ed231b9506b9a59f5c",
    BASE+"RE-012-node115-listen-bind/records.json":
        "6539525df761261a46bad34a65a408ba10068c968c2db5d1d7f4bc986aff89e7",
}
WINDOWS = "a6aa4b6efa53d70cf629a8ba74226b83a9ba2d3e2b3e504eb39425d776624bc1"
PREVIOUS = "5992e5860bb10a0ce4ff18126570d8d8695323a0f44016ad270cc3913390701f"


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
    inputs = {key: checked(args.input_root/key, value) for key, value in PINS.items()}
    prior = json.loads(checked(HERE.parent/"RE-002-node115-tokio-runtime-drops-link/linked-comparison.json", PREVIOUS))
    require(prior["target_sha256"] == TARGET, "drop packet")
    sources, templates = {}, {}

    def archived(label, path, i):
        prefix = BASE+"RE-012-node115-"+path+"/"
        payload = bytes.fromhex(inputs[prefix+"rebuilt.hex"].decode())
        table = prefix+"records.json"
        doc = json.loads(inputs[table])
        r = doc["records"][i]
        start, n = r["source_offset"], r["source_size"]
        raw = payload[start:start+n]
        require(doc["target_sha256"] == TARGET and digest(raw) == r["source_body_sha256"], "original source")
        require(len(raw) == n == r["end"]-r["start"], "extent")
        sources[label] = raw
        src = dict(path=prefix+"rebuilt.hex", offset=start, encoding="hex", length=n, body_sha256=digest(raw))
        rel = dict(path=table, pointer=["records", i, "relocations"])
        refs = [(item["offset"], item["kind"], item["addend"]) for item in r["relocations"]]
        require(all(k in (4, 9) and a == -4 and raw[q:q+4] == bytes(4) for q, k, a in refs), "fields")
        templates[label] = dict(source=src, relocations=rel, refs=refs, symbol=r["symbol"])

    def operand(v, q):
        return pc(read(v), v, q)

    def drop_set(n):
        found = sorted(va for va, size, a, b, same in prior["trials"] if size == same == n and a == b)
        require(all(len(read(va)) == n for va in found), "previous extents")
        return found

    def prior_image(registered):
        src = registered["source"]
        n = src.get("length", registered["end"]-registered["start"])
        buf = bytes.fromhex(inputs[src["path"]].decode())[src["offset"]:src["offset"]+n]
        require(len(buf) == n and digest(buf) == src["body_sha256"], "prior candidate")
        return buf

    records, trials, alternatives, packed = [], [], [], bytearray()
    seen = set()

    def compare(va, label, resolutions):
        raw = sources[label]
        n = len(raw)
        spec = templates[label]
        fields = []
        for (p, k, a), (dest, options) in zip(spec["refs"], resolutions, strict=True):
            fields.append([p, k, None, dest, a])
        image = apply(raw, va, fields)
        end, fde = frames[va]
        target = read(va)
        require(end-va == n, "extent")
        count = sum(a == b for a, b in zip(image, target))
        trials.append([va, label, [field[3] for field in fields], digest(image), digest(target), count])
        if image != target:
            return
        require(va not in seen, "duplicate winner")
        seen.add(va)
        row = old.get(va)
        if row:
            require(row["end"] == end and row["target_body_sha256"] == digest(target), "prior target")
            if row["source"]["body_sha256"] == digest(target):
                return
        controls = []
        for i, (p, k, name, dest, a) in enumerate(fields):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([p, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
            for other in resolutions[i][1]:
                if other == dest:
                    continue
                trial[i][3] = other
                wrong = apply(raw, va, trial)
                require(wrong != target, "wrong choice")
                alternatives.append([va, p, other, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        build = dict(template=label, fields=fields, controls=controls, control_offset=controls[0][0],
                     control_sha256=controls[0][1], symbol=spec["symbol"],
                     source=spec["source"], relocations=spec["relocations"])
        info = dict(start=va, end=end, length=n, fde=fde, component="transport",
                    dependency="rust-core", builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        if row:
            previous = prior_image(row)
            mismatch = row.get("comparison_mode") == "extent-mismatch"
            require((mismatch and len(previous) != n) or (not mismatch and previous == raw), "prior candidate")
            info.update(id=row["id"], status="upgrade", prior_sha256=digest(previous),
                        component=row["component"], dependency=row["dependency"])
            if mismatch:
                info["prior"] = dict(id=row["id"], start=va, end=end, target_length=n, target_body_sha256=digest(target),
                                     source=row["source"], evidence=row["evidence"], status="length mismatch")
        else:
            info.update(id=f"node115-tokio-delay-drops-{va:x}", status="new")
        records.append(info)
        packed.extend(image)

    sizes = {96: "sleep", 114: "wait", 126: "delay", 287: "retry"}
    for length, index in ((96, 2), (114, 3), (126, 1), (287, 4)):
        archived(sizes[length], "listen-bind", index)
    timers = drop_set(136)
    errors = sorted(u for u, r in old.items() if r["end"]-u == 209 and "io..error..Error" in r["label"]
                    and r["source"]["body_sha256"] == r["target_body_sha256"] == digest(read(u)))
    first, second, unwind, abort = [operand(0x5cef850, p) for p in (38, 55, 126, 132)]
    free, = {operand(u, 540) for u in (0x14193f0, 0x14196d0)}
    proof = dict(timers=timers, errors=errors)
    for va, (end, fde) in sorted(frames.items()):
        n = end-va
        if n not in sizes:
            continue
        if n in (96, 287):
            timer = min((u for u in timers if u > va), default=timers[-1])
        else:
            timer = max((u for u in timers if u < va), default=timers[0])
        # Adjacent candidates on both sides supply local substitution controls.
        i = timers.index(timer)
        arm = timer, timers[max(i-2, 0):i+3]
        if n == 287:
            error = min((u for u in errors if u > va), default=errors[-1])
            release = error, errors
            sites = [(first, []), release, (second, []), arm, (free, []), arm,
                     (abort, []), (abort, []), (free, []), (unwind, [])]
        else:
            sites = [(first, []), (second, []), arm, arm, (unwind, []), (abort, [])]
        compare(va, sizes[n], sites)
    require(len(seen) == 45 and len(records) == 44, "coverage")
    report = dict(target_sha256=TARGET, pins=PINS, previous=PREVIOUS, registry_sha256=WINDOWS, templates=templates,
                  proof=proof, trials=trials, records=records, alternatives=alternatives,
                  code_bytes=len(packed), code_sha256=digest(packed))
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
