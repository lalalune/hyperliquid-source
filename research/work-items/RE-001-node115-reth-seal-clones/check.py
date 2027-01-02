"""Check header sealing and hardfork clone probes on the static #115 ELF."""
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.parent / "RE-001-node115-genesis-account-cleanup"))
from rebuild import prior, sha, fde_extents, check, load, upsert_windows, summarize

DATA, DOC = HERE / "objects.bin", HERE / "records.json"
SEAL, REF, VALUE = 0x5bd43f0, 0x5bd4490, 0x5bd44c0
CLONE = [("_rjem_malloc", 0x64df480), ("handle_alloc_error", 0x64df490)]
CASES = {
    SEAL: (0x5bd4478, "seal genesis header with cached hash",
           [("hash_slow", 0x64df880), ("memcpy", 0x64df508),
            ("_Unwind_Resume", 0x63f0a50), ("panic_in_cleanup", 0x64df4c0)]),
    REF: (0x5bd44b9, "hardfork reference erased box clone", CLONE),
    VALUE: (0x5bd44e8, "hardfork value erased box clone", CLONE),
}


def build(out):
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    lib = out / "libseal.rlib"
    objects = [p.read_bytes() for p in out.glob("dup.dup.*.rcgu.o")]
    objects.extend(subprocess.check_output(["ar", "p", lib, m]) for m in
                   subprocess.check_output(["ar", "t", lib], text=True).splitlines() if m.endswith(".o"))
    symbols = {}
    for data in objects:
        obj = ELFFile(io.BytesIO(data))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"] or (sym.name != "seal" and "9clone_box" not in sym.name):
                continue
            if not (sym["st_info"]["type"] == "STT_FUNC" and sym.name not in symbols):
                raise AssertionError()
            sec = obj.get_section(sym["st_shndx"])
            if not (not sym["st_value"] and sym["st_size"] == sec.data_size):
                raise AssertionError()
            fields = []
            rels = obj.get_section_by_name(".rela" + sec.name)
            if rels:
                table = obj.get_section(rels["sh_link"])
                for r in rels.iter_relocations():
                    target = table.get_symbol(r["r_info_sym"])
                    name = target.name or obj.get_section(target["st_shndx"]).name
                    fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                       symbol=name, addend=r["r_addend"]))
            lsda = obj.get_section_by_name(".gcc_except_table." + sym.name)
            symbols[sym.name] = sec.data(), fields, lsda.data() if lsda else None
    return symbols


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    def body(a):
        return read(a, fdes[a]["end"]-a)

    def word(a):
        return int.from_bytes(read(a, 8), "little")

    dyn = elf.get_section_by_name(".rela.dyn")
    got = {k: v for k, kind, v in struct.iter_unpack("<QQq", dyn.data()) if kind == 8}
    for slot, dest in [(0x64df880, 0x1426dc0), (0x64df4c0, 0x1680cab),
                       (0x64df480, 0x6355830), (0x64df490, 0x141e251)]:
        if not (got[slot] == dest):
            raise AssertionError()
    for sec, slot, name in [(dyn, 0x64df508, "memcpy"), (elf.get_section_by_name(".rela.plt"),
                             prior.target(prior.insns(read(0x63f0a50, 6), 0x63f0a50)[0]), "_Unwind_Resume")]:
        table = elf.get_section(sec["sh_link"])
        if not ([table.get_symbol(r["r_info_sym"]).name for r in sec.iter_relocations()
                if r["r_offset"] == slot] == [name]):
            raise AssertionError()
    site, = [i for i in prior.insns(body(0x5bccf90), 0x5bccf90) if i.address == 0x5bcd535]
    if not (site.mnemonic == "call" and prior.target(site) == SEAL):
        raise AssertionError()
    names = ("Frontier Homestead Dao Tangerine SpuriousDragon Byzantium Constantinople Petersburg "
             "Istanbul MuirGlacier Berlin London ArrowGlacier GrayGlacier Paris Shanghai Cancun Prague "
             "Osaka Bpo1 Bpo2 Bpo3 Bpo4 Bpo5 Amsterdam").split()
    for vt, width, clone, method, lens, ptrs in [
            (0x64be690, 8, REF, 0x5bd4370, 0x940b88, 0x64be870),
            (0x64be970, 1, VALUE, 0x144dcd0, 0x45a5d0, 0x63f5e08)]:
        if not (got[vt+0x28] == vt-32 and got[vt+0x30] == method):
            raise AssertionError()
        for base, off in [(vt, 0x20), (vt-32, 0x18)]:
            if not (word(base) == 0 and word(base+8) == word(base+16) == width and got[base+off] == clone):
                raise AssertionError()
        if not ([prior.target(i) for i in prior.insns(body(method), method) if i.mnemonic == "lea"] == [lens, ptrs]):
            raise AssertionError()
        if not ([read(got[ptrs+8*i], word(lens+8*i)).decode() for i in range(len(names))] == names):
            raise AssertionError()
        print(hex(vt), width, hex(clone), hex(method), len(names), "fork names")
    symbols = build(out)
    records, blob = [], bytearray()
    for a, (end, label, expected) in CASES.items():
        if not (fdes[a]["end"] == end and fdes[a]["section"] == ".text"):
            raise AssertionError()
        key, = [s for s, (b, _, _) in symbols.items() if len(b) == end-a and (s == "seal") == (a == SEAL)]
        raw, fields, table = symbols[key]
        for r, (symbol, dest) in zip(fields, expected, strict=True):
            if not (symbol in r["symbol"] and r["kind"] == (4 if symbol == "_Unwind_Resume" else 9)):
                raise AssertionError()
            if not (r["addend"] == -4 and raw[r["offset"]:r["offset"]+4] == bytes(4)):
                raise AssertionError()
            r["destination"] = dest
        native = body(a)
        lsda = None
        if a == SEAL:
            if not (fdes[a]["lsda"] == 0x3fc9fc and len(table) == 28):
                raise AssertionError()
            lsda = read(0x3fc9fc, len(table))
        else:
            if not (fdes[a]["lsda"] is None and table is None):
                raise AssertionError()
        m = check(a, raw, fields, table, native, lsda)
        print(hex(a), hex(end), sha(raw), m)
        for off, reason in [(0, "instruction"), (fields[0]["offset"], "destination"), (None, "extent")]:
            bad = bytearray(native)
            if off is None:
                bad.pop()
            else:
                bad[off] ^= 1
            try:
                check(a, raw, fields, table, bad, lsda)
            except AssertionError as e:
                if not (str(e) == reason):
                    raise AssertionError()
                print("rejected", reason, off)
            else:
                raise AssertionError("corruption accepted")
        records.append(dict(start=a, end=end, label=label, symbol=key, source_offset=len(blob),
                            target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=m,
                            relocations=fields, lsda=lsda.hex() if lsda else None))
        blob.extend(raw)
    summary = summarize([r["comparison"] for r in records])
    print(prior.SHA, summary)
    return bytes(blob), dict(target_sha256=prior.SHA, records=records, summary=summary)


def main():
    action, directory = sys.argv[1:]
    if not (action in ("--record", "--register", "--check")):
        raise AssertionError()
    blob, doc = run(Path(directory))
    artifact = (json.dumps(doc, indent=2)+"\n").encode()
    if action == "--record":
        DATA.write_bytes(blob)
        DOC.write_bytes(artifact)
        return
    if not (DATA.read_bytes() == blob and DOC.read_bytes() == artifact):
        raise AssertionError()
    pins = {str(DATA): sha(blob), str(DOC): sha(artifact)}
    current = load()
    for i, r in enumerate(doc["records"]):
        a, end = r["start"], r["end"]
        label = r["label"]
        w = dict(id=f"node115-reth-header-{a:x}", label=f"{label} (layout probe, 0x{a:x})",
                 component="foundation", dependency="vendored-crates", target="node115", start=a, end=end,
                 target_body_sha256=r["target_body_sha256"], evidence=str(DOC),
                 source=dict(path=str(DATA), encoding="binary", offset=r["source_offset"], length=end-a,
                             body_sha256=r["source_body_sha256"]),
                 source_kind="Rust 1.95.0 reth header and fork layout probe",
                 boundary_basis="Complete #115 FDE, equal-size symbol and checked LSDA presence",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in current["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if action == "--register":
            if not (hits in ([], [w])):
                raise AssertionError(hits)
            upsert_windows([w], shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
        else:
            if not (hits == [w] and pins.items() <= current["evidence_sha256"].items()):
                raise AssertionError()


if __name__ == "__main__":
    main()
