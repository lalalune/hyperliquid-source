"""Resolve TCP and ABCI limited display helpers and the integer formatter."""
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
FRAME = BASE+"RE-012-node115-frame-read/"
ABCI = BASE+"RE-009-node115-abci-evm-filter-identity/"
DECIMAL = BASE+"RE-008-node115-consensus-referenced-helpers/"
PINS = {
    FRAME+"rebuilt.hex": "ba720e7fda68833318b61e0df5f72fba4b06137f54fc95683ca5cebfeea430f5",
    FRAME+"records.json": "e69ff1e6bbfe85a91c6a7ba6aa4cd093a9febbfcb37806a59834124601815df8",
    ABCI+"paired.bin": "78b5e70caea77104ba637b771cb5db7c0fed08f136d3a90f6474fae7cefe1861",
    ABCI+"paired.json": "625631bf8cbbbba484a703120453c94e8f33b374bf304561f6e4206835ac8b63",
    DECIMAL+"format.bin": "30f467453654bfa1aa74558ac210561e86d1f780baa150da4f3bcb92097c17af",
    DECIMAL+"format.json": "5eff1649dde961ac618211ed60fc16ac6dae4c88992382897ade06da08966aed",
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


    jobs = {0x2600090: (FRAME, 1), 0x582a1a0: (FRAME, 0), 0x2600210: (ABCI, 6),
            0x5829da0: (ABCI, 7), 0x24a6610: (DECIMAL, 2)}
    held = set(jobs)
    sources = {FRAME: ("records.json", "rebuilt.hex"), ABCI: ("paired.json", "paired.bin"),
               DECIMAL: ("format.json", "format.bin")}
    def ref(u, p):
        require(u not in held, "held-out source")
        return pc(read(u), u, p)

    def exact(u):
        require(u not in held and digest(read(u)) == old[u]["target_body_sha256"]
                == old[u]["source"]["body_sha256"], "helper "+hex(u))
        return u


    left, right = ref(0x241e280, 113), ref(0x4d9b0a0, 113)
    require(left == ref(0x241e280, 226) == 0x24a6610, "listener integer")
    require(right == ref(0x4d9b0a0, 226) == ref(0x53d4ce0, 113) == ref(0x53d4ce0, 226),
            "RPC integer")
    require(frames[left][0]-left == frames[right][0]-right == 421, "integer extents")
    require(ref(0x2adce40, 970) == ref(0x2a64130, 576) == 0x2600090, "listener")
    require(ref(0x5443930, 2206) == ref(0x5ab4390, 2330) == 0x582a1a0, "RPC")
    require(ref(0x2adce40, 1490) == ref(0x269a1b0, 2178) == 0x2600210, "listener peer")
    require(ref(0x5443930, 2138) == ref(0x4e34320, 2178) == 0x5829da0, "RPC peer")

    decimal_offsets = (46, 271, 290, 341, 392, 411)
    def decimal(u):
        return [ref(exact(u), p) for p in decimal_offsets]

    integer = decimal(right)
    for u in (0x15eac20, 0x46dcde0, 0x4773410):
        require(integer == decimal(u), "integer peer")
    require(integer[1] == integer[-1] and data[integer[0]:integer[0]+8] == b"00010203", "decimal")

    def writer(u):
        require(frames[u][0]-u == 120, "limited writer peer extent")
        args = [ref(u, p) for p in (38, 45, 61, 103)]
        require(data[args[-1]:args[-1]+5] == b"[...]", "ellipsis")
        return args

    first, second = writer(0x25ffc10), writer(0x58296a0)
    require(first[1:3] == second[1:3], "format string and method")
    roles = {left: integer, 0x2600090: [left]+first, 0x2600210: [left]+first,
             0x582a1a0: [right]+second, 0x5829da0: [right]+second}
    writers = [first, second, writer(0x14ce4e0), writer(0x41ca180), writer(0x4769ff0)]
    groups = [[left, right, 0x15eac20, 0x46dcde0, 0x4773410], [r[0] for r in writers],
              [r[3] for r in writers], sorted(set(integer))]
    options = {x: group for group in groups for x in group}
    witnesses = dict(integer=integer, formatters=[left, right], writers=writers)
    packed, records, alternatives = bytearray(), [], []
    for va in sorted(held):
        row = old.get(va)
        end, fde = frames[va]

        group, index = jobs[va]
        table, section = (group+k for k in sources[group])
        orig = files[table]["records"][index]
        require(orig["end"]-orig["start"] == end-va, "compiler size")
        raw = files[section][orig["source_offset"]:orig["source_offset"]+end-va]
        require(digest(raw) == orig["source_body_sha256"], "raw digest")
        refs = orig["relocations"]
        fields = [[r["offset"], r.get("kind", r.get("type")), None, dest, r["addend"]]
                  for r, dest in zip(refs, roles[va], strict=True)]
        name = orig.get("symbol") or orig["source_symbol"]
        image = apply(raw, va, fields)
        target = read(va)
        require(image == target, "unmasked "+hex(va))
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
        build.update(source=dict(path=section, offset=orig["source_offset"], encoding="hex" if group == FRAME else "binary",
                                 body_sha256=digest(raw)),
                     relocations=dict(path=table, pointer=["records", index, "relocations"]))
        item = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image),
                    offset=len(packed), unlinked_sha256=digest(raw),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)),
                    status="upgrade", id=row["id"], component=row["component"],
                    prior_sha256=digest(raw))
        require(row["end"] == end and row["target_body_sha256"] == digest(image)
                and row["source"]["path"] == section and payload(row["source"], end-va) == raw
                and orig["start"] == va and lookup(row["relocations"]) == refs, "prior")
        item["previous_equal_bytes"] = item["before_raw_equal_bytes"]
        if "dependency" in row:
            item["dependency"] = row["dependency"]
        records.append(item)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, records=records,
                  witnesses=witnesses, alternatives=alternatives, code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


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
