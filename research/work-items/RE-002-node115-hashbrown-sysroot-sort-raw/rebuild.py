"""Compare complete compiler outputs to node #115 without any placement or normalization."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-002-node115-sysroot-residual-census"
SELECTION = "8c734312a8afbb65a0b999ed4ec15fb92bbac916fa6813dee1f409bfa888c9d0"
CENSUS = "38e8cb00c4889f5e9a790219ffca0b1b254549331307ac4f1e3940e05816acdf"
RESIDUALS = "55ed9bc25a378ac2433b8a0d021ed548df438fe4d88afdb8f17d346d5ccd595f"


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(path, expected):
    raw = path.read_bytes()
    require(digest(raw) == expected, path)
    return json.loads(raw)


def compiler(build, selection):
    methods = {}
    members = selection["members"]
    chosen = selection["candidates"]
    for i, name in enumerate(members):
        path, = sorted(build.glob("**/deps/"+name))
        obj = ELFFile(BytesIO(path.read_bytes()))
        require(obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL", "release object")
        relocated = {s["sh_info"] for s in obj.iter_sections() if s["sh_type"] in ("SHT_RELA", "SHT_REL")}
        targets = {key: row for key, row in chosen.items() if i in row["members"]}
        sizes = {t["size"] for t in targets.values()}
        found = set()
        for symbol in obj.get_section_by_name(".symtab").iter_symbols():
            if symbol["st_info"]["type"] != "STT_FUNC" or symbol["st_size"] not in sizes or symbol["st_value"]:
                continue
            idx = symbol["st_shndx"]
            if not isinstance(idx, int) or idx == 0 or idx in relocated:
                continue
            section = obj.get_section(idx)
            code = section.data()
            key = digest(code)
            if key not in targets:
                continue
            require(section["sh_flags"] & 4 and len(code) == symbol["st_size"] == targets[key]["size"],
                    "complete compiler function")
            label = symbol.name
            if "5alloc11collections5btree17dedup_sorted_iter" in label and "8Iterator4next" in label:
                role = "DedupSortedIter::next"
            else:
                require("4core5slice4sort6shared" in label, "sort namespace")
                role, = [f for f in ("median3_rec", "insertion_sort_shift_left", "sort4_stable", "insert_tail")
                         if f in label]
            old, family, aliases = methods.setdefault(key, (code, role, []))
            require(code == old and role == family, "consistent aliases")
            aliases.append(dict(member=name, symbol=label))
            found.add(key)
        require(found == targets.keys(), "missing complete section")
    require(methods.keys() == chosen.keys() and len(methods) == 25, "unique definitions")
    return methods


def compare(args):
    root = args.prior / PRIOR
    selection = pinned(PACKET/"selection.json", SELECTION)
    for name, pin in selection["inputs"].items():
        require(digest((root/"harnesses"/name).read_bytes()) == pin, "harness input")
    methods = compiler(args.build, selection)
    census = pinned(root/"census.json", CENSUS)
    residual = pinned(root/"residual-verdicts.json", RESIDUALS)["fdes"]["0x4eb9c60"]
    require("0x4e67900" in residual["evidence"], "prior caller control")
    archived = {r["start"]: r for r in census["records"]}
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == census["target"]["sha256"] == TARGET, "original ELF")
    _, intervals, _ = fde_extents(image)
    frames = {f["start"]: f for f in intervals if f["section"] == ".text"}
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    def body(v):
        off = v - text["sh_addr"] + text["sh_offset"]
        return image[off:off+frames[v]["end"]-v]

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def witness(v, caller, site):
        code = body(caller)
        require(caller != v, "outside caller")
        for addr, size, op, _ in md.disasm_lite(code, caller):
            if addr >= site:
                break
        require(addr == site and size == 5 and op == "call" and code[site-caller] == 0xe8, "direct call")
        j = site-caller+1
        require(site+5+struct.unpack_from("<i", code, j)[0] == v, "target")
        row = dict(caller=caller, site=site, sha256=digest(code))
        if caller in archived:
            prior = archived[caller]
            field, = [r for r in prior["relocations"] if r["offset"] == j]
            require(prior["target_body_sha256"] == digest(code) and prior["end"] == caller+len(code) and
                    field["kind"] in (2,4) and field["addend"] == -4 and field["width"] == 4, "archived caller")
            row.update(earlier_harness=prior["harness"], call_field=field)
        return row

    records, blob = [], bytearray()
    for key, (code, role, aliases) in methods.items():
        n = len(code)
        sites = {int(v): calls for v, calls in selection["candidates"][key]["refs"].items()}
        hits = {v for v, f in frames.items() if f["end"] == v+n and body(v) == code}
        require(hits == sites.keys() and hits.isdisjoint(archived), "complete matches")
        for v in sorted(hits):
            native = body(v)
            require(code == native and digest(native) == key, "unmasked comparison")
            calls = [witness(v, caller, site) for caller, site in sites[v]]
            require(calls and len({r["site"] for r in calls}) == len(calls), "outside references")
            for i in range(8*n):
                bad = bytearray(code)
                bad[i//8] ^= 1 << (i%8)
                require(bad != native and digest(bad) != key, "bit control")
            require(code[:-1] != native and code+b"\x00" != native, "extent controls")
            dep = "rust-alloc" if role == "DedupSortedIter::next" else "rust-core"
            f = frames[v]
            records.append(dict(id=f"node115-sysroot-sort-raw-{v:x}", start=v, end=v+n, bytes=n,
                                fde=f["fde"], role=role, dependency=dep, calls=calls,
                                source_body_sha256=key, target_body_sha256=digest(native),
                                source_offset=len(blob), raw_equal_bytes=n, relocation_bytes=0))
            blob.extend(code)
    calls = [c for r in records for c in r["calls"]]
    require(len(calls) == 65 and sum("call_field" in c for c in calls) == 41 and
            len({r["start"] for r in records}) == 42 and len(blob) == 13787, "cohort")
    report = dict(target_sha256=TARGET, selection_sha256=SELECTION, earlier_census=CENSUS,
                  earlier_residuals=RESIDUALS, preserved_caller=dict(address=0x4eb9c60, verdict=residual["verdict"]),
                  methods={key: aliases for key, (_, _, aliases) in methods.items()},
                  records=records, bodies_sha256=digest(blob))
    return {"bodies.bin": bytes(blob), "records.json": (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, "42 complete FDEs, 13787 raw bytes, 65 independent calls, zero relocations")
