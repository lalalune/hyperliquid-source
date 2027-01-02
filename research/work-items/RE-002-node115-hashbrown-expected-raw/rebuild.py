"""Compare complete compiler outputs to node #115 without any placement or normalization."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
INPUTS = {
    "thinlto_sv1": {
        "Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
        "Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
        "src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557"
    },
    "thinlto_sv2": {
        "Cargo.toml": "2dbe2d279e78085cf25e29d563b09d35fcad73de29025ff0405d95ca81e4cfbb",
        "Cargo.lock": "cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc",
        "src/main.rs": "7ce2b0d31785c14a53242e6f8f28c08fe56ee53e217bc0c241e0cc4855477dd3"
    },
    "thinlto_w2b": {
        "Cargo.lock": "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7",
        "Cargo.toml": "b4b68e2e594ee88e14e7775ddcabcc2fd83d64fa45f8d6e5d47570de6b944463",
        "src/main.rs": "0d08822f213a6c1e7043fc16a1088b0b0f5e9921ea8ef3966e1a004aea4c0728"
    }
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
EXPECTED = "d7d9da6f61c62538adc015b06d41a264c28113085428be6a7df049ba5fe14430"
METHODS = {
    "thinlto_sv1": ("thinlto_sv1-eefa8ce319e0a58e.thinlto_sv1.cf3fd98d9b3cfffe-cgu.04.rcgu.o",
        "_ZN41_$LT$T$u20$as$u20$serde..de..Expected$GT$3fmt17h7117799b6c51ce45E.llvm.8610447465574363238"),
    "thinlto_sv2": ("thinlto_sv2-1f48a23967b8faa4.thinlto_sv2.aba4b4b649778d93-cgu.05.rcgu.o",
        "_ZN46_$LT$T$u20$as$u20$serde_core..de..Expected$GT$3fmt17h503ccf3f4e300b6fE.llvm.11940446710479788154"),
    "thinlto_w2b": ("thinlto_w2b-0ff057be855b225a.thinlto_w2b.77283dc3a18e1c8e-cgu.07.rcgu.o",
        "_ZN46_$LT$T$u20$as$u20$serde_core..de..Expected$GT$3fmt17h716860edea9c9f64E.llvm.4086799462819578755"),
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiler(build, harness):
    objname, name = METHODS[harness]
    path, = sorted((build/harness).glob("**/deps/"+objname))
    raw = path.read_bytes()
    elf = ELFFile(BytesIO(raw))
    table = elf.get_section_by_name(".symtab")
    t, = table.get_symbol_by_name(name)
    idx = t["st_shndx"]
    section = elf.get_section(idx)
    code = section.data()
    require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL" and
            section["sh_flags"] & 4 and t["st_info"]["type"] == "STT_FUNC" and not t["st_value"] and
            len(code) == t["st_size"] == 24 and digest(code) == EXPECTED, "full compiler symbol")
    require(not any(s["sh_type"] in ("SHT_RELA", "SHT_REL") and s["sh_info"] == idx
                    for s in elf.iter_sections()), "unexpected relocation")
    witnesses = []
    for sec in elf.iter_sections():
        if sec["sh_type"] != "SHT_RELA" or not sec.name.startswith(".rela.data.rel.ro."):
            continue
        relocs = list(sec.iter_relocations())
        if len(relocs) != 1:
            continue
        r, = relocs
        if table.get_symbol(r["r_info_sym"])["st_shndx"] != idx:
            continue
        target = elf.get_section(sec["sh_info"])
        require(r["r_offset"] == 24 and r["r_info_type"] == 1 and r["r_addend"] == 0 and
                target.data() == struct.pack("<QQQQ", 0, 32, 8, 0), "dispatch layout")
        witnesses.append(target.name)
    require(witnesses, "compiler receiver")
    return code, dict(member=objname, symbol=name, dispatch=witnesses)


def compare(args):
    root = args.prior / PRIOR
    methods = {}
    for harness, inputs in INPUTS.items():
        for filename, pin in inputs.items():
            require(digest((root/"harness"/harness/filename).read_bytes()) == pin, "compiler inputs")
        code, info = compiler(args.build, harness)
        require(all(code == old for old, _ in methods.values()), "independent implementations")
        methods[harness] = code, info
    raw = (root/"rejections.json").read_bytes()
    require(digest(raw) == REJECTED, "Wave 20 controls")
    rejected = {row[0]: row for row in json.loads(raw)["rows"]}
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "original ELF")
    _, intervals, _ = fde_extents(image)
    frames = {f["start"]: f for f in intervals if f["section"] == ".text"}
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    relro = elf.get_section_by_name(".data.rel.ro")
    def body(v):
        off = v - text["sh_addr"] + text["sh_offset"]
        return image[off:off+frames[v]["end"]-v]

    hits = sorted(v for v, f in frames.items() if f["end"] == v+24 and body(v) == code)
    require(hits == [0x21d5f00, 0x3b5f020, 0x57a7060], "complete direct matches")
    slots = {slot: q for slot, info, q in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if info == 8 and relro["sh_addr"] <= slot < relro["sh_addr"]+relro["sh_size"]}
    blob, records = bytearray(), []
    for v in hits:
        native = body(v)
        require(native == code and digest(native) == EXPECTED, "exact bytes")
        sites = sorted(j for j, q in slots.items() if q == v)
        for j in sites:
            off = j - relro["sh_addr"] + relro["sh_offset"]
            require(j % 8 == 0 and image[off-24:off] == struct.pack("<QQQ", 0, 32, 8)
                    and not any(p in slots for p in range(j-24, j, 8)), "null drop, size, alignment")
        for i in range(24*8):
            bad = bytearray(code)
            bad[i//8] ^= 1 << (i%8)
            require(bad != native and digest(bad) != digest(native), "bit control")
        require(code[:-1] != native and code+b"\x00" != native, "extent controls")
        f = frames[v]
        row = dict(id=f"node115-expected-raw-{v:x}", dependency="vendored-crates", slots=sites,
                   start=v, end=f["end"], fde=f["fde"], bytes=24, raw_equal_bytes=24,
                   target_body_sha256=digest(native), source_body_sha256=EXPECTED,
                   relocation_bytes=0, source_offset=len(blob))
        if v in rejected:
            prior = rejected[v]
            require(prior[:4] == [v, v+24, "no_tier", 3] and prior[4] == METHODS["thinlto_sv1"][1].split(".llvm.")[0],
                    "earlier exclusion")
            row["previous_rejection"] = prior
        records.append(row)
        blob.extend(code)
    require([len(row["slots"]) for row in records] == [3, 1, 1] and
            [row["start"] for row in records if "previous_rejection" in row] == [0x21d5f00], "support")
    report = dict(target_sha256=TARGET, inputs=INPUTS, previous_rejections_sha256=REJECTED,
                  methods={key: info for key, (_, info) in methods.items()}, records=records, bodies_sha256=digest(blob))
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
    print(TARGET, "3 complete FDEs, 72 raw bytes, 5 dispatch references, zero relocations")
