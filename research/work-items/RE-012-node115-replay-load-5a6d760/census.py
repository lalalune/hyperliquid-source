"""Compare the saved ThinLTO object with node #115, without executing either."""
import argparse
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BASE = PACKET.parent / "RE-012-node115-replay-cold-quorum-load"
sys.path[:0] = [str(ROOT / "tools"), str(BASE)]
import byte_progress as bp
from fde_extents import eh_frame_records
from verify import Elf, TARGET, TARGET_SHA256, facts, normalize

START, END = 0x5a6d760, 0x5a6db2a
WINDOW_PREFIX = "node115-fp-i3927-replay-load-5a6d760"
# Target VAs in order of the object's relocations, including repeated uses.
DEST = [
    0x64e0918, 0x59dbfb0, 0x64e0a98, 0x43bf07, 0x64df6e8, 0x64b8b50, 0x50db0f0,
    0x64df4a0, 0x93b0f0, 0x5647da0, 0x64df480, 0x64df508, 0x64b8050, 0x64b8038,
    0x64df9f0, 0x93a9f7, 0x64b83b8, 0x64b8b68, 0x64df6a0, 0x64df490,
    0x5a4fc10, 0x63f0a50, 0x5a50710, 0x64df4a0, 0x63f0a50, 0x64df4c0,
    0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0,
]
# GOT, vtable, Location, personality, and incoming loader pointer.
RELATIVE = {
    0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df4a0: 0x635de30,
    0x64df4c0: 0x1680cab, 0x64df6a0: 0x1680c30, 0x64df6e8: 0x141e3a0,
    0x64df9f0: 0x5c87d50, 0x64e0918: 0x64f06c0, 0x64e0a98: 0x1689420,
    0x64b8068: 0x5a353a0, 0x64b8070: 0x5a2c040, 0x64b83b8: 0x5a49fc0,
    0x64b83d0: 0x1457040, 0x64b8038: 0x44e31f, 0x64b8b50: 0x44aca3,
    0x64b8b68: 0x44aca3, 0x64efa28: 0x5cad7b0, 0x64e7450: START,
}


def record(data, offset):
    length, = struct.unpack_from("<I", data, offset)
    return data[offset:offset + 4 + length]


def extract(out):
    found = []
    for path in (out / "target/release/deps").glob("hl-*.hl.*.rcgu.o"):
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            tab = obj.get_section_by_name(".symtab")
            for sym in tab.iter_symbols():
                if "23load_replay_cold_quorum" not in sym.name or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                text = obj.get_section(sym["st_shndx"])
                body = text.data()
                bp.require(sym["st_value"] == 0 and sym["st_size"] == len(body), "partial symbol")
                rels = obj.get_section_by_name(".rela" + text.name)
                rows = []
                for rel in rels.iter_relocations():
                    target = tab.get_symbol(rel["r_info_sym"])
                    name = target.name or obj.get_section(target["st_shndx"]).name
                    rows.append(dict(offset=rel["r_offset"], kind=rel["r_info_type"],
                                     addend=rel["r_addend"], symbol=name, width=4))
                lsda = obj.get_section_by_name(".gcc_except_table." + sym.name)
                offsets = {}
                for rel in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
                    idx = tab.get_symbol(rel["r_info_sym"])["st_shndx"]
                    if isinstance(idx, int) and obj.get_section(idx).name in (text.name, lsda.name):
                        bp.require(rel["r_info_type"] == 2 and rel["r_addend"] == 0, "CFI relocation")
                        offsets[obj.get_section(idx).name] = rel["r_offset"]
                start = offsets[text.name] - 8
                bp.require(offsets[lsda.name] == start + 17, "LSDA field")
                fde = record(obj.get_section_by_name(".eh_frame").data(), start)
                found.append((body, rows, fde, lsda.data()))
    result, = found
    return result


def check_dynamic():
    with TARGET.open("rb") as stream:
        elf = ELFFile(stream)
        rels = elf.get_section_by_name(".rela.dyn")
        got = {}
        for slot, info, addend in struct.iter_unpack("<QQq", rels.data()):
            if slot in RELATIVE:
                bp.require(info == 8 and slot not in got, "relative relocation")
                got[slot] = addend
            if slot == 0x64df508:
                symbol = elf.get_section(rels["sh_link"]).get_symbol(info >> 32)
                bp.require(info & 0xffffffff == 6 and symbol.name == "memcpy", "memcpy slot")
                got[slot] = symbol.name
        bp.require(got == {**RELATIVE, 0x64df508: "memcpy"}, "target data edge")
        return {hex(k): hex(v) if isinstance(v, int) else v for k, v in got.items()}


def matches(src, target, rows):
    if len(src) != END - START or len(target) != len(src) or len(rows) != len(DEST):
        return False
    if not bp.compare(src, target, rows)["relocation_qualified"]:
        return False
    for r, address in zip(rows, DEST):
        disp, = struct.unpack_from("<i", target, r["offset"])
        if r["addend"] != -4 or START + r["offset"] + 4 + disp != address:
            return False
    return True


def compare(src, rows, fde, lsda):
    data = TARGET.read_bytes()
    bp.require(bp.digest(data) == TARGET_SHA256, "wrong node")
    elf = Elf(data)
    target = elf.read(START, END - START)
    bp.require(matches(src, target, rows), "code or relocation mismatch")
    bp.require(elf.read(0x44aca3, 16) == b"node/src/node.rs", "Location file")
    bp.require(elf.read(0x93a9f7, 43) == b"called `Result::unwrap()` on an `Err` value", "unwrap")
    cies, fdes = eh_frame_records(data)
    frame, = [f for f in fdes if f["start"] < END and f["end"] > START]
    bp.require((frame["start"], frame["end"]) == (START, END), "FDE extent")
    cie = cies[frame["cie"]]
    bp.require(cie["personality_slot"] == 0x64efa28, "personality")
    native = record(elf.read(frame["fde"], 128), 0)
    # Exclude CIE backlink, relocated initial PC and relocated LSDA pointer.
    bp.require(fde[:4] + fde[12:17] + fde[21:] == native[:4] + native[12:17] + native[21:], "CFI")
    bp.require(len(lsda) == 76 and elf.read(frame["lsda"], len(lsda)) == lsda, "LSDA")
    for i in range(len(src)):
        bad = bytearray(target)
        bad[i] ^= 1
        bp.require(not matches(src, bad, rows), f"accepted mutation {i}")
    bp.require(not matches(src[:-1], target, rows) and not matches(src, target + b"\xcc", rows),
               "length control")
    return dict(start=START, end=END, source_offset=0, source_body_sha256=bp.digest(src),
                target_body_sha256=bp.digest(target), instructions=len(normalize(target, START)),
                relocations=rows, destinations=list(map(hex, DEST)), dynamic=check_dynamic(),
                observed=facts(elf), comparison=bp.compare(src, target, rows),
                frame=frame, cie=cie, source_fde=fde.hex(), target_fde=native.hex(),
                lsda=lsda.hex(), bit_flips_rejected=len(src), length_changes_rejected=2)


def build_delta(records, bodies_sha, census_sha):
    r, = records
    prefix = PACKET.relative_to(ROOT).as_posix()
    body, evidence = prefix + "/bodies.bin", prefix + "/census.json"
    bp.require(r["source_body_sha256"] == bodies_sha and r["comparison"]["relocation_qualified"],
               "unverified source")
    window = dict(id=WINDOW_PREFIX, label="Replay cold quorum load (0x5a6d760)",
                  component="node-runtime", target="node115", start=r["start"], end=r["end"],
                  target_body_sha256=r["target_body_sha256"], source_kind="first-party clean-room rebuild",
                  boundary_basis="Unique .eh_frame FDE, incoming pointer, matching STT_FUNC and LSDA",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]),
                  source=dict(path=body, encoding="binary", offset=0, length=END-START, body_sha256=bodies_sha))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    body, report = PACKET / "bodies.bin", PACKET / "census.json"
    if args.build:
        inputs = extract(args.build)
    else:
        bp.require(not args.write, "--write requires --build")
        r, = json.loads(report.read_text())["records"]
        inputs = body.read_bytes(), r["relocations"], bytes.fromhex(r["source_fde"]), bytes.fromhex(r["lsda"])
    result = compare(*inputs)
    output = json.dumps(dict(target_sha256=TARGET_SHA256, records=[result]), indent=2) + "\n"
    if args.write:
        report.write_text(output)
        body.write_bytes(inputs[0])
    bp.require(output == report.read_text() and body.read_bytes() == inputs[0], "rebuild mismatch")
    print(json.dumps({k: v for k, v in result["comparison"].items() if not isinstance(v, list)}))
    print(f"{result['instructions']} instructions, {len(result['relocations'])} bound operands, "
          f"FDE CFI and {len(inputs[3])} LSDA bytes checked, {result['bit_flips_rejected']} "
          f"mutations and {result['length_changes_rejected']} length changes rejected")
