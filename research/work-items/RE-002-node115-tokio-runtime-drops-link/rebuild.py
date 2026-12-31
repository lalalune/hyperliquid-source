"""Place Tokio drop glue across all matching complete #115 FDE sizes."""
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
    BASE+"RE-001-node115-foundation-blocking-handoff/rebuilt.hex":
        "cea235651da176605a375f9fe9be7b67fc2bcd323e3e6a765e88e14b82364be9",
    BASE+"RE-012-node115-client-deadlines/rebuilt.hex":
        "3a57fd66c186f6ed16c752fe9bb3fa63fbf6f8bf7ccefdc98e5b66523d97044c",
    BASE+"RE-012-node115-listen-bind/rebuilt.hex":
        "63ae4af57a13375a5a7480945b3df3d48562808ebb8a87ed231b9506b9a59f5c",
    BASE+"RE-012-node115-tcp-client/rebuilt.hex":
        "1546dafabd4ccddae3787da740dcf38bc13a7d9ecb3c3550224ed694a7af9dc8",
    BASE+"RE-012-node115-tcp-stream-polls/rebuilt.hex":
        "fa42e2b38d2a57fe1300595f36099d6488ccaf747082ad7821a1b8498a3a317e",
}
WINDOWS = "a6aa4b6efa53d70cf629a8ba74226b83a9ba2d3e2b3e504eb39425d776624bc1"
PROBE = {
    "Cargo.toml": "463ec3741b2ceafac0729ae87c959d368d5c982b2f484eb310d1a2ec1ee0e938",
    "Cargo.lock": "5ec20698dfc73bd5a86bcd0e7e5f68fd19cf1a703dfc08c5ddef1a20920575c0",
    "src/main.rs": "3f6c70a1836f364531f76882c845d8df9d26aa802d9f03d62b82bd3b9b41473f",
}


def compiler(directory):
    out = {}
    suffixes = {
        43: "tokio..runtime..scheduler..Handle$GT$17",
        136: "core..option..Option$LT$tokio..runtime..Timer$GT$$GT$17",
        145: "tokio..runtime..io..registration..Registration$GT$17",
    }
    for name, expected in PROBE.items():
        checked(HERE/"probe"/name, expected)
    for obj in sorted(directory.glob("blockprobe-*.blockprobe.*-cgu.*.rcgu.o")):
        unit = int(obj.name.split("-cgu.")[1].split(".")[0])
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        require(elf.header["e_type"] == "ET_REL" and elf.header["e_machine"] == "EM_X86_64", "object")
        sections = list(elf.iter_sections())
        for i, sec in enumerate(sections):
            n = sec["sh_size"]
            if n not in suffixes or not sec.name.startswith(".text._ZN4core3ptr"):
                continue
            if "drop_in_place$LT$"+suffixes[n] not in sec.name:
                continue
            raw = sec.data()
            rels, = [s for s in sections if s["sh_type"] == "SHT_RELA" and s["sh_info"] == i]
            syms = sections[rels["sh_link"]]
            fn, = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] == i]
            require(fn["st_size"] == n and fn["st_value"] == 0 and ".text."+fn.name == sec.name, "STT_FUNC")
            refs = []
            for entry in rels.iter_relocations():
                sym = syms.get_symbol(entry["r_info_sym"])
                name = sym.name or sections[sym["st_shndx"]].name.removeprefix(".text.")
                p, k, a = entry["r_offset"], entry["r_info_type"], entry["r_addend"]
                require(k in (4, 9) and a == -4 and raw[p:p+4] == bytes(4), "compiler fields")
                refs.append([p, k, name, a])
            require(n not in out, "duplicate")
            out[n] = raw, dict(unit=unit, section_index=i, symbol=fn.name,
                               relocations=refs, unlinked_sha256=digest(raw))
    require(set(out) == set(suffixes), "missing drop glue")
    return out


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
    archived = {k: bytes.fromhex(checked(args.input_root/k, value).decode()) for k, value in PINS.items()}
    dynamic = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8}
    units = compiler(args.target_dir)
    source, templates = bytearray(), {}
    for length, (section, spec) in sorted(units.items()):
        templates[length] = dict(spec, offset=len(source), length=length)
        source.extend(section)

    def role(address, tag):
        r = old[address]
        require(tag in r["label"] and r["target_body_sha256"] == r["source"]["body_sha256"]
                == digest(read(address)), "role "+hex(address))
        slot, = (p for p, a in dynamic.items() if a == address)
        return slot

    timer = role(0x5ceafd0, "TimerEntry")
    registration = role(0x5cf31f0, "registration..Registration")
    first = role(0x5ce8da0, "drop_slow")
    second = role(0x5ce86d0, "drop_slow")
    last = role(0x5ce88e0, "drop_slow")
    abort = role(0x1680cab, "panic_in_cleanup")
    unwind, = {pc(read(u), u, 126) for u in (0x5cef850, 0x5cf1d70)}
    require({pc(read(u), u, 38) for u in (0x5cef850, 0x5cf1d70)} == {first}, "Arc first")
    require({pc(read(u), u, 55) for u in (0x5cef850, 0x5cf1d70)} == {second}, "Arc second")
    require(pc(read(0x4781080), 0x4781080, 456) == last, "registration Arc")
    roles = {43: [first, second], 136: [timer, first, second, None, unwind, abort],
             145: [registration, first, second, last, None, last, unwind, abort]}
    handles = [
        0x1471ba0, 0x14d5940, 0x14f0680, 0x152c280, 0x158b580, 0x15ac360, 0x15bef70,
        0x15de520, 0x15deac0, 0x15f4bc0, 0x16a7200, 0x16b9f70, 0x16cefc0, 0x16de430,
        0x16e6f30, 0x16f3e50, 0x171a7a0, 0x1726a30, 0x17333e0, 0x1741290, 0x174e7b0,
        0x1757db0, 0x1767360, 0x26b0fd0, 0x29edd50, 0x2ab55b0, 0x2ab7550, 0x2c9bdc0,
        0x2dfb4a0, 0x2e65da0, 0x2e6b1f0, 0x2e7bf00, 0x2e82e50, 0x2e8d900, 0x36dc2a0,
        0x4780e70, 0x4783ae0, 0x4e50fd0, 0x5953bf0, 0x5a4de00, 0x5a4f0e0, 0x5b1f940,
        0x5cdd360, 0x5cdd390, 0x5cea290, 0x5cef820, 0x5cf1ce0, 0x5cf3480, 0x5cf8100,
    ]
    for v in handles:
        require(frames[v][0] == v+43, "layout candidate")
    symbols = {}
    candidates = {}
    for va, (end, fde) in sorted(frames.items()):
        n = end-va
        if n not in units:
            continue
        raw, spec = units[n]
        fields = []
        for (p, k, name, a), dst in zip(spec["relocations"], roles[n], strict=True):
            if dst is None:
                require(name == units[43][1]["symbol"], "local handle")
                dst = max((u for u in handles if u < va), default=handles[0])
            else:
                require(symbols.setdefault(name, dst) == dst, "consistent symbol resolution")
            fields.append([p, k, name, dst, a])
        candidates[va] = apply(raw, va, fields), fields

    records, trials, alternatives, packed = [], [], [], bytearray()
    matched = {n: [] for n in units}
    for va, (image, fields) in candidates.items():
        end, fde = frames[va]
        target = read(va)
        n = len(image)
        raw, spec = units[n]
        equal = sum(a == b for a, b in zip(image, target))
        trials.append([va, n, digest(image), digest(target), equal])
        if image != target:
            continue
        matched[n].append(va)
        row = old.get(va)
        if row:
            require(row["end"] == end and row["target_body_sha256"] == digest(target), "prior target")
            if row["source"]["body_sha256"] == digest(target):
                continue
        controls = []
        for i, field in enumerate(fields):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
            options = handles if field[1] == 4 and field[2] != "_Unwind_Resume" else []
            if n == 43:
                options = [first, second, last]
            for other in options:
                if other == field[3]:
                    continue
                trial[i][3] = other
                wrong = apply(raw, va, trial)
                require(wrong != target, "wrong choice")
                alternatives.append([va, field[0], other, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        build = dict(unit=spec["unit"], section_index=spec["section_index"], symbol=spec["symbol"],
                     template=n, fields=fields, controls=controls, control_offset=controls[0][0],
                     control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=n, fde=fde, component="foundation",
                    dependency="rust-core", builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        if row:
            src = row["source"]
            length = src.get("length", n)
            previous = archived[src["path"]][src["offset"]:src["offset"]+length]
            require(len(previous) == length and digest(previous) == src["body_sha256"], "prior image")
            mismatch = row.get("comparison_mode") == "extent-mismatch"
            require((mismatch and length != n) or (not mismatch and previous == raw), "prior candidate")
            prior = dict(id=row["id"], start=va, end=end, target_length=n, target_body_sha256=digest(target),
                         source=dict(src, length=length), evidence=row["evidence"],
                         status="length mismatch" if mismatch else "unlinked")
            if not mismatch:
                prior["pointer"] = row["relocations"]["pointer"]
            info.update(id=row["id"], status="upgrade", prior_sha256=digest(previous), prior=prior,
                        component=row["component"], dependency=row["dependency"])
        else:
            info.update(id=f"node115-tokio-runtime-drops-{va:x}", status="new")
        records.append(info)
        packed.extend(image)
    require(matched[43] == handles and len(matched[136]) == 35 and len(matched[145]) == 31, "coverage")
    require(len(records) == 106 and sum(r["status"] == "upgrade" for r in records) == 7, "prior placements")
    report = dict(target_sha256=TARGET, pins=PINS, registry_sha256=WINDOWS, probe=PROBE, templates=templates,
                  handles=handles, roles=roles, symbols=symbols, trials=trials, records=records, alternatives=alternatives,
                  source_sha256=digest(source), code_bytes=len(packed), code_sha256=digest(packed))
    return {"unlinked-code.bin": source, "linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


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
