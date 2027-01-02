"""RE-001 #3929. Pretty JSON HIP-3 deposit FDE in the unassigned S3 residual."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(Path("research/work-items") / "RE-001-node115-genesis-account-cleanup"))
sys.path.insert(0, "research/work-items/RE-001-node115-runtime-config-rmp")
from replay import frames, stable_names
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
ROOT, RES, KEY, PAIRS = 0x5360b00, 0x5963a10, 0x510d230, 0x504df00
COPY, PANIC, ADD, SUB = 0x64df508, 0x64df730, 0x64df520, 0x64df848
LOC = {0x64a1eb8: (664, 42), 0x64a8078: (2022, 9), 0x64a8048: (2032, 9)}
LITERAL = {0x924e2c: b"user_to_deposit", 0x91c251: b"internal error: entered unreachable code"}
CALL = {KEY: "serialize_key", PAIRS: "collect_seq", RES: "do_reserve_and_handle"}
SLOT = {PANIC: ("panicking5panic", 0x1680e60), COPY: ("memcpy", None),
        ADD: ("panic_const_add_overflow", 0x1681da0), SUB: ("panic_const_sub_overflow", 0x1681e40)}
DESTS = {ROOT: [0x924e2c, KEY, PAIRS, COPY, RES, RES, 0x91c251, 0x64a1eb8, PANIC,
                RES, RES, RES, 0x64a8078, ADD, 0x64a8048, SUB]}
PATHS = {ROOT: [(0x567b020, 0x567b03c, KEY), (0x567b020, 0x567b076, ROOT)]}


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    dyn = elf.get_section_by_name(".rela.dyn")
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", dyn.data()) if k == 8}
    if not ([(k & 0xffffffff, elf.get_section(dyn["sh_link"]).get_symbol(k >> 32).name)
            for a, k, t in struct.iter_unpack("<QQq", dyn.data()) if a == COPY] == [(6, "memcpy")]):
        raise AssertionError()

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    with (Path("research/work-items") / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    defs = {}
    for path in (out / "gcgu16").glob("replies.*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_size"] and sym.name:
                defs[sym.name] = (path, obj, sym)
    targets = dict(frames(prior.NODE, {(a, fdes[a]["end"]) for a in PATHS}))
    rows, blob, helpers, rejected = [], b"", {}, 0
    bound = {}
    for a, dests in DESTS.items():
        fde = fdes[a]
        n = fde["end"]-a
        if not (fde["section"] == ".text" and not fde["lsda"]):
            raise AssertionError()
        if not (ledger[a] == fde["end"] == 0x5360d5f):
            raise AssertionError()
        key = b"hip3_backstop_liquidator_state"
        if not (read(0x928e56, len(key)) == key):
            raise AssertionError()
        if not (read(0x567b030, 12) == bytes.fromhex("488d35") + struct.pack("<i", 0x928e56-0x567b037) + bytes.fromhex("ba1e000000")):
            raise AssertionError()
        tag = "Hip3BackstopLiquidatorState"
        name, = [s for s in defs if "replies.."+tag+"$GT$9serialize" in s and defs[s][2]["st_size"] == n]
        path, obj, sym = defs[name]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (sym["st_value"] == 0 and len(raw) == sym["st_size"] == n):
            raise AssertionError((name, len(raw), n))
        if not (obj.get_section_by_name(".gcc_except_table."+name) is None):
            raise AssertionError()
        rel = obj.get_section_by_name(".rela"+sec.name)
        fields = []
        for r, dest in zip(rel.iter_relocations(), dests, strict=True):
            ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
            k, off = r["r_info_type"], r["r_offset"]
            if not (r["r_addend"] == -4 and raw[off:off+4] == bytes(4)):
                raise AssertionError()
            field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=ref.name)
            if dest in CALL:
                if not (k == 4 and CALL[dest] in ref.name and dest in fdes):
                    raise AssertionError()
                if not (bound.setdefault(dest, ref.name) == ref.name):
                    raise AssertionError()
            elif dest in SLOT:
                role, addr = SLOT[dest]
                if not (k == 9 and role in ref.name and links.get(dest) == addr):
                    raise AssertionError()
                field["resolved"] = addr or "memcpy"
            else:
                owner = obj
                if ref["st_shndx"] == "SHN_UNDEF":
                    _, owner, ref = defs[ref.name]
                data = owner.get_section(ref["st_shndx"])
                pos = ref["st_value"]
                if not (k == 2):
                    raise AssertionError()
                field["section"] = data.name
                if dest in LOC:
                    local = data.data()[pos:pos+24]
                    _, length, line, column = struct.unpack("<QQII", local)
                    _, size, tl, tc = struct.unpack("<QQII", read(dest, 24))
                    if not ((line, column) == (tl, tc) == LOC[dest]):
                        raise AssertionError()
                    rr = owner.get_section_by_name(".rela"+data.name)
                    ptr, = [q for q in rr.iter_relocations() if q["r_offset"] == pos]
                    if not (ptr["r_info_type"] == 1):
                        raise AssertionError()
                    symbol = owner.get_section(rr["sh_link"]).get_symbol(ptr["r_info_sym"])
                    start = symbol["st_value"] + ptr["r_addend"]
                    filename = owner.get_section(symbol["st_shndx"]).data()[start:start+length]
                    if not (filename.endswith(b"serde_json/src/ser.rs")):
                        raise AssertionError()
                    if not (read(links[dest], size).endswith(b"serde_json/src/ser.rs")):
                        raise AssertionError()
                    field.update(line=line, column=column, source="serde_json/src/ser.rs")
                else:
                    literal = LITERAL[dest]
                    if not (data.data()[pos:pos+len(literal)] == literal == read(dest, len(literal))):
                        raise AssertionError()
                    field["literal"] = literal.decode()
            fields.append(field)
        native = read(a, n)
        metrics = check(a, raw, fields, b"", native, b"")
        print(hex(a), n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "fixed")
        item = dict(start=a, end=a+n, fde=fde["fde"], symbol=name, relocations=fields,
                    source_body_sha256=sha(raw), target_body_sha256=sha(native), comparison=metrics)
        cfi = targets[a, a+n]
        local_frames = frames(path, {(0, n)})
        if not (len(cfi) > 1 and local_frames and all(rows_ == cfi for _, rows_ in local_frames)):
            raise AssertionError()
        print(tag, len(cfi)-1, "equal CFI rows")
        for parent, site, target in PATHS[a]:
            ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
            if not (ins.mnemonic == "call"):
                raise AssertionError()
            if not (prior.target(ins) == target):
                raise AssertionError()
        for i in range(n+1):
            bad = bytearray(native)
            if i == n:
                bad.pop()
            else:
                bad[i] ^= 1
            try:
                check(a, raw, fields, b"", bad, b"")
            except AssertionError as e:
                if not (str(e) in ("instruction", "destination", "extent")):
                    raise AssertionError()
                rejected += 1
            else:
                raise AssertionError("accepted corruption")
        item.update(tag=tag, source_offset=len(blob), edges=PATHS[a], cfi=cfi)
        rows.append(item)
        blob += raw
    for dest, symbol in bound.items():
        _, obj, sym = defs[symbol]
        sec = obj.get_section(sym["st_shndx"])
        x, y = sec.data(), read(dest, fdes[dest]["end"]-dest)
        h = dict(role=CALL[dest], source_size=len(x), target_size=len(y),
                 source_sha256=sha(x), target_sha256=sha(y))
        if len(x) == len(y):
            fields = []
            for q in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
                if not (q["r_info_type"] in (2, 4, 9)):
                    raise AssertionError()
                fields.append(q["r_offset"])
            mask = {o+i for o in fields for i in range(4)}
            h.update(offsets=fields, differences=[i for i in range(len(x)) if i not in mask and x[i]!=y[i]])
        helpers[hex(dest)] = h
        print(hex(dest), CALL[dest], len(x), len(y), len(h["differences"]) if "differences" in h else "extent")
    print(rejected, "mutations rejected, one FDE, no helper credit")
    return blob, dict(target_sha256=prior.SHA, records=rows, helpers=helpers)


def main():
    mode, out = sys.argv[1:]
    if not (mode in ("--record", "--register", "--check")):
        raise AssertionError()
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    if not (BIN.read_bytes() == raw and stable_names(DOC.read_bytes()) == stable_names(record)):
        raise AssertionError()
    record = DOC.read_bytes()
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        w = dict(id=f"node115-hip3-deposit-pretty-{a:x}", component="dex-registry", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} pretty JSON Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO dex-registry serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, HIP-3 wrapper edges and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-dex-registry.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
