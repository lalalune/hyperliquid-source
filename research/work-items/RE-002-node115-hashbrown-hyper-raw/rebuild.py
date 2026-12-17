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
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
HARNESS = "hl_w17_conc"
INPUTS = {
    "Cargo.lock": "58eab5a97e0cba937bf4a4a5dd8c9b0a4c6ffda96c2ea936a1e93929b4d3b817",
    "Cargo.toml": "261f8c0f938be61b55d9e275c6b0a6c62097646dd3040e8ac90f8f6ed05b1f81",
    "bin_w17/Cargo.toml": "89efb17bad3fb294e0195de23da31be5f0862738c72975576c163e491892940b",
    "bin_w17/src/main.rs": "1b5fe1042030327b5d9c04d0be3bac17475d3efae17672995fb4ad2de537b39c",
    "lib_w17/Cargo.toml": "b1d0ea6bd39b47538675200361bc51311e716336d17c107cbc8befd58e8d56cc",
    "lib_w17/src/lib.rs": "d8e925c045f7e17d7030c081319ad16713d710e5519c27925f1f6390d73b3ada",
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
PREFIX = "hl_w17_conc_bin-e74d91f6e59e240d.hl_w17_conc_lib-bb689dd9aeac18cb.hl_w17_conc_lib.a468ebde956241c7-cgu."
SECTIONS = {
    21: (PREFIX + "03.rcgu.o.rcgu.o",
         "_ZN4core3ptr40drop_in_place$LT$bytes..bytes..Bytes$GT$17hc5bf4c7908612d13E",
         "9653e6c3ce37f90e61b7fbd32cd11e4645ebfe3d03ec8271e1efebe0079349be"),
    69: (PREFIX + "06.rcgu.o.rcgu.o",
         "_ZN98_$LT$h2..proto..streams..prioritize..Prioritized$LT$B$GT$$u20$as$u20$"
         "bytes..buf..buf_impl..Buf$GT$9remaining17hefce3f742dd35d41E",
         "1b7701b64e3f85801c9ee03ff1b4f5882c2cf90f520e99d0929fc010fd9304f3"),
}
CALLS = {0x152de90: 0x152e0aa, 0x1767560: 0x176777d, 0x2afcf40: 0x2afd03d, 0x2afd080: 0x2afd17d}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiler(build, n, variant=None):
    objname, name, expected = SECTIONS[n]
    if variant:
        objname, name = variant
    path, = (build/HARNESS).glob("**/deps/"+objname)
    raw = path.read_bytes()
    elf = ELFFile(BytesIO(raw))
    table = elf.get_section_by_name(".symtab")
    t, = table.get_symbol_by_name(name)
    idx = t["st_shndx"]
    section = elf.get_section(idx)
    code = section.data()
    require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL" and
            section["sh_flags"] & 4 and t["st_info"]["type"] == "STT_FUNC" and not t["st_value"] and
            len(code) == t["st_size"] == n and digest(code) == expected, "full compiler symbol")
    require(not any(s["sh_type"] in ("SHT_RELA", "SHT_REL") and s["sh_info"] == idx
                    for s in elf.iter_sections()), "unexpected relocation")
    aliases = [s.name for s in table.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and
               s["st_shndx"] == idx and s["st_size"] == n and not s["st_value"]]
    return code, dict(member=objname, symbol=name, sha256=digest(code), aliases=sorted(aliases))


def compare(args):
    root = args.prior / PRIOR
    for filename, pin in INPUTS.items():
        require(digest((root/"harness"/HARNESS/filename).read_bytes()) == pin, "compiler inputs")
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

    methods, raw_hits = {}, {}
    for n in SECTIONS:
        code, info = compiler(args.build, n)
        hits = sorted(v for v, f in frames.items() if f["end"] == v+n and body(v) == code)
        require(len(hits) == {21: 22, 69: 3}[n], "full FDE matches")
        methods[n] = code, dict(info, matches=hits)
        raw_hits.update({q: n for q in hits})
    alternate = (PREFIX + "09.rcgu.o.rcgu.o",
                 "_ZN4core3ptr38drop_in_place$LT$h2..ext..Protocol$GT$17hf8afe578004b8226E")
    code, alt = compiler(args.build, 21, alternate)
    require(code == methods[21][0], "transparent drop glue alias")
    methods[21][1]["other_example"] = alt
    # These references corroborate outside callers and object layout only.
    # None participates in the construction of either method.
    locations = {}
    for addr, info, q in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if q not in raw_hits or info != 8:
            continue
        require(addr % 8 == 0 and relro["sh_addr"] <= addr <=
                relro["sh_addr"] + relro["sh_size"] - 24 and q not in locations, "RELATIVE slot")
        start = addr - relro["sh_addr"] + relro["sh_offset"]
        size, alignment = struct.unpack_from("<QQ", image, start+8)
        locations[q] = dict(slot=addr, size=size, alignment=alignment)
    require(sorted(locations) == methods[21][1]["matches"], "all object dispatch references")
    calls = {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, site in CALLS.items():
        code = body(start)
        ins, = [i for i in md.disasm(code, start) if i.address == site]
        require(ins.mnemonic == "call" and ins.size == 5 and ins.bytes[0] == 0xe8, "direct call")
        q = site+5+struct.unpack_from("<i", ins.bytes, 1)[0]
        require(raw_hits.get(q) == 69, "outside caller")
        calls.setdefault(q, []).append(dict(start=start, site=site, sha256=digest(code)))
    require(sorted(calls) == methods[69][1]["matches"], "all buffer callbacks")

    records, excluded, blob = [], [], bytearray()
    for v, n in sorted(raw_hits.items()):
        code, info = methods[n]
        native = body(v)
        require(code == native and digest(native) == info["sha256"], "unmasked comparison")
        f = frames[v]
        r = dict(start=v, end=v+n, bytes=n, fde=f["fde"], lsda=f["lsda"],
                 source_body_sha256=info["sha256"], target_body_sha256=digest(native),
                 raw_equal_bytes=n, relocation_bytes=0, controls=n*8+2)
        for index in range(8*n):
            bad = bytearray(code)
            bad[index//8] ^= 1 << (index%8)
            require(bad != native and digest(bad) != digest(native), "bit edit")
        require(code[:-1] != native and code+b"\x00" != native, "extent controls")
        if v in rejected:
            row = rejected[v]
            require(row[1] == v+n and row[2] == "no_tier" and row[3] == len(info["matches"]),
                    "preserved earlier rejection")
            r.update(previous_rejection=row)
        if n == 21:
            ref = locations[v]
            r.update(layout=ref, dependency="rust-core")
            if (ref["size"], ref["alignment"]) != (32, 8):
                require(v == 0x4534de0 and ref["size"] == 88, "incompatible layout")
                excluded.append(r)
                continue
        else:
            r.update(calls=calls[v], dependency="vendored-crates")
        r.update(id=f"node115-hyper-raw-{v:x}", source_offset=len(blob))
        records.append(r)
        blob.extend(code)
    require(len(excluded) == 1 and len(records) == 24 and len(blob) == 648, "selected extents")
    report = dict(target_sha256=TARGET, inputs=INPUTS, previous_rejections_sha256=REJECTED,
                  harness=HARNESS, methods={n: t for n, (code, t) in methods.items()}, records=records,
                  excluded=excluded, bodies_sha256=digest(blob))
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
    print(TARGET, "24 complete FDEs, 648 raw bytes, zero relocations, one layout exclusion")
