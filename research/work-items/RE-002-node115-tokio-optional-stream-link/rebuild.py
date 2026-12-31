"""Place Tokio socket and Stream cleanup across all matching complete #115 FDE sizes."""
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
    BASE+"RE-012-node115-tcp-client/rebuilt.hex":
        "1546dafabd4ccddae3787da740dcf38bc13a7d9ecb3c3550224ed694a7af9dc8",
    BASE+"RE-012-node115-tcp-client/records.json":
        "6a2d96c0cc97477860f7aa0c78434d742f2b3e1ad5a22213b932707f28df691b",
}
WINDOWS = "a6aa4b6efa53d70cf629a8ba74226b83a9ba2d3e2b3e504eb39425d776624bc1"
PREVIOUS = "5992e5860bb10a0ce4ff18126570d8d8695323a0f44016ad270cc3913390701f"


def option(directory):
    checked(HERE/"option.rs", "7de397bd6803d303412938b6afca7178442ae1c27a138651f7ea59ffce7da9b8")
    checked(HERE/"build.sh", "57d8ca702875a6b14ceb8698664f826c1cfa74f273a8651c2125b51bcdba2427")
    found = []
    prefix = ".text._ZN4core3ptr85drop_in_place$LT$core..option..Option$LT$net_utils..tcp..asynchronous..Stream"
    for obj in sorted(directory.glob("option.option.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        sections = list(elf.iter_sections())
        for i, s in enumerate(sections):
            if not s.name.startswith(prefix):
                continue
            raw = s.data()
            rels, = [x for x in sections if x["sh_type"] == "SHT_RELA" and x["sh_info"] == i]
            syms = sections[rels["sh_link"]]
            fn, = [x for x in syms.iter_symbols() if x["st_info"]["type"] == "STT_FUNC" and x["st_shndx"] == i]
            require(fn["st_size"] == len(raw) == 197 and fn["st_value"] == 0, "Option extent")
            refs, names = [], []
            for entry in rels.iter_relocations():
                sym = syms.get_symbol(entry["r_info_sym"])
                name = sym.name or sections[sym["st_shndx"]].name.removeprefix(".text.")
                p, k, a = entry["r_offset"], entry["r_info_type"], entry["r_addend"]
                require(k in (4, 9) and a == -4 and raw[p:p+4] == bytes(4), "compiler fields")
                refs.append([p, k, a])
                names.append(name)
            roles = ["PollEvented", "close", "Registration", "Traffic", "Traffic", "Compression", "Compression",
                     "close", "Registration", "Traffic", "Traffic", "Compression", "Compression",
                     "_Unwind_Resume", "panic_in_cleanup", "panic_in_cleanup"]
            require(all(r in n for r, n in zip(roles, names, strict=True)), "symbol roles")
            unit = int(obj.name.split("-cgu.")[1].split(".")[0])
            found.append((raw, dict(unit=unit, section_index=i, symbol=fn.name, names=names, refs=refs,
                                    unlinked_sha256=digest(raw))))
    result, = found
    return result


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
                     source=spec.get("source"), relocations=spec.get("relocations"))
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
            info.update(id=f"node115-tokio-optional-stream-{va:x}", status="new")
        records.append(info)
        packed.extend(image)

    for key, index in (("socket", 6), ("stream", 1), ("traffic", 2), ("compression", 3)):
        archived(key, "tcp-client", index)
    sources["option"], templates["option"] = option(args.target_dir)
    registrations = drop_set(145)
    polls = [0x14cea00, 0x16fbe00, 0x26eace0, 0x26ead80, 0x4ee5320, 0x4ee53c0]
    require(all("PollEvented" in old[v]["label"] and digest(read(v)) == old[v]["target_body_sha256"]
                == old[v]["source"]["body_sha256"] for v in polls), "poll roles")
    groups = {"traffic": [0x29f0f60, 0x2abc8b0, 0x2ca0820, 0x5956560, 0x5a52520, 0x5b24790],
              "compression": [0x29eeb00, 0x2ab8d80, 0x2c9cb10, 0x5953da0, 0x5a4fb70, 0x5b1fbb0]}
    proof = dict(registrations=registrations, polls=polls, groups=groups)
    close, = {operand(0x14744a0, q) for q in (57, 89)}
    unwind, abort = [operand(0x5cef850, q) for q in (126, 132)]
    small = operand(0x1616c70, 23)
    large, = {operand(0x47634e0, q) for q in (73, 132)}
    require(small != large, "distinct Arc cleanup")

    def nearest(va, choices):
        return min(choices, key=lambda a: abs(va-a))

    for va, (end, fde) in sorted(frames.items()):
        n = end-va
        if n == 148:
            for label, outer in (("compression", small), ("traffic", large)):
                resolves = [(a, [small, large]) for a in (small, small, outer, small, outer)]
                compare(va, label, resolves+[(unwind, []), (abort, [])])
        elif n in (80, 184, 197):
            label = {80: "socket", 184: "stream", 197: "option"}[n]
            reg = nearest(va, registrations)
            i = registrations.index(reg)
            release = reg, registrations[max(0, i-2):i+3]
            arm = [(close, []), release]
            if n != 80:
                for key in ("traffic", "compression"):
                    helpers = groups[key]
                    arm.extend([(nearest(va, helpers), helpers)]*2)
            for dst in polls:
                suffix = [(unwind, []), (abort, [])]
                if n != 80:
                    suffix.append((abort, []))
                compare(va, label, [(dst, polls)]+arm+arm+suffix)
    require(all(v in seen for values in groups.values() for v in values), "local drop coverage")
    require(len(records) == 35, "coverage")
    report = dict(target_sha256=TARGET, pins=PINS, previous=PREVIOUS, registry_sha256=WINDOWS, templates=templates,
                  proof=proof, source_sha256=digest(sources["option"]), trials=trials, records=records, alternatives=alternatives,
                  code_bytes=len(packed), code_sha256=digest(packed))
    return {"unlinked-code.bin": sources["option"], "linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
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
