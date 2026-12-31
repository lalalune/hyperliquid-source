"""Static #115 token flag comparison. Resolve the sole call using its actual symbol."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections
from fde_extents import fde_extents

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, SEARCH = 0x3C4A8C0, 0x4556D70
WINDOW_PREFIX = "node115-re004-token-flag-"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    r, = records
    p = HERE.relative_to(ROOT).as_posix()
    body, evidence = p + "/bodies.bin", p + "/census.json"
    assert r["source_body_sha256"] == bodies_sha
    return {"evidence_sha256": {body: bodies_sha, evidence: census_sha}, "windows": [{
        "id": WINDOW_PREFIX + "3c4a8c0", "component": "assets", "target": "node115",
        "label": "Spot metadata token present with clear flag (0x3c4a8c0)",
        "start": VA, "end": VA + 238, "target_body_sha256": r["target_body_sha256"],
        "source_kind": "first-party clean-room rebuild",
        "source": {"path": body, "encoding": "binary", "offset": 0,
                   "length": 238, "body_sha256": bodies_sha},
        "boundary_basis": "Complete .text FDE, Rust STT_FUNC and corresponding CFI",
        "evidence": evidence, "relocations": {"path": evidence,
                                             "pointer": ["records", 0, "relocations"]},
    }]}


def word(b, off):
    return struct.unpack_from("<i", b, off)[0]


def frame(b, off):
    return b[off:off + 4 + word(b, off)]


def symbols(path):
    for filename in sorted(path.glob("flag.*.rcgu.o")):
        with filename.open("rb") as stream:
            e = ELFFile(stream)
            table = e.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not any(
                        s in sym.name for s in ("8is_clear17h", "16binary_search_by17h")):
                    continue
                idx = sym["st_shndx"]
                section = e.get_section(idx)
                assert sym["st_value"] == 0 and section.data_size == sym["st_size"]
                rel = e.get_section_by_name(".rela" + section.name)
                rows = []
                if rel:
                    assert rel["sh_info"] == idx
                    for r in rel.iter_relocations():
                        rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                         addend=r["r_addend"], symbol=table.get_symbol(r["r_info_sym"]).name))
                pc, = [r for r in e.get_section_by_name(".rela.eh_frame").iter_relocations()
                       if table.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
                assert pc["r_info_type"] == 2 and pc["r_addend"] == 0
                eh = e.get_section_by_name(".eh_frame").data()
                at = pc["r_offset"] - 8
                yield sym.name, section.data(), rows, frame(eh, at), frame(eh, at+4-word(eh, at+4))


def validate(body, helper, rows, name, target, expected):
    assert len(body) == len(target) == 238 and len(helper) == len(expected) == 289
    assert rows == [dict(offset=155, width=4, kind=4, addend=-4, symbol=name)]
    assert body[154:159] == b"\xe8" + bytes(4)
    assert helper == expected
    placed = bytearray(body)
    struct.pack_into("<i", placed, 155, SEARCH + rows[0]["addend"] - (VA + 155))
    assert placed == target
    return sha(placed)


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == DIGEST
    secs = {s["name"]: s for s in sections(image)}
    text = secs[".text"]
    assert text["address"] - text["offset"] == 4096
    fdes = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}

    def read(va, size):
        assert text["address"] <= va and va + size <= text["address"] + text["size"]
        return image[va-4096:va-4096+size]

    root, dep = sorted(symbols(Path(sys.argv[1])), key=lambda x: len(x[1]))
    name, body, rows, _, _ = root
    search, helper, empty, _, _ = dep
    assert "8is_clear17h" in name and "16binary_search_by17h" in search and not empty
    frames = {}
    for va, (_, code, _, obj, cie) in [(VA, root), (SEARCH, dep)]:
        f = fdes[va]
        assert f["end"] == va + len(code) and f["lsda"] is None
        at = f["fde"]
        linked = frame(image, at)
        assert frame(image, f["cie"]) == cie
        assert at+4-word(linked, 4) == f["cie"] and at+8+word(linked, 8) == va
        assert word(linked, 12) == len(code)
        assert obj[12:] == linked[12:] + bytes(4)
        frames[hex(va)] = dict(extent=f, cie=cie.hex(), target=linked.hex(), source=obj.hex())
    target, expected = read(VA, 238), read(SEARCH, 289)
    assert read(VA+238, 2) == b"\xcc\xcc" and fdes[VA]["next_index_upper_bound"] == VA+240
    placed = validate(body, helper, rows, search, target, expected)
    assert VA + 159 + word(target, 155) == SEARCH
    metrics = compare(body, target, rows)
    assert metrics["raw_equal_bytes"] == 235 and metrics["relocation_qualified"]
    twins = [v for v, f in fdes.items() if f["end"] - v == 238
             and read(v, 155) == body[:155] and read(v+159, 79) == body[159:]]
    assert twins == [VA]
    # The caller uses a GOT slot, unlike the direct E8 inside is_clear.
    rela = secs[".rela.dyn"]
    raw = image[rela["offset"]:rela["offset"]+rela["size"]]
    slot = 0x64E7818
    assert [(k, a) for p, k, a in struct.iter_unpack("<QQq", raw) if p == slot] == [(8, VA)]
    caller = 0x2BB33A0
    assert fdes[caller]["end"] > 0x2BB3511
    setup = read(0x2BB3413, 7)
    call = read(0x2BB34BE, 16)
    assert setup.hex() == "4c8db990000000"
    assert call[:8].hex() == "4c89ff4c89e6ff15" and call[12:].hex() == "84c07443"
    assert 0x2BB34CA + word(call, 8) == slot
    args = [body, helper, rows, search, target, expected]
    for arg, off in [(0, 0xe), (0, 0xdB), (0, 155), (4, 155), (1, 288)]:
        bad = list(args)
        changed = bytearray(args[arg])
        changed[off] ^= 1
        bad[arg] = bytes(changed)
        try:
            validate(*bad)
        except AssertionError:
            continue
        raise AssertionError((arg, off))
    record = dict(start=VA, end=VA+238, source_offset=0, file_offset=VA-4096, symbol=name, frames=frames,
                  source_body_sha256=sha(body), target_body_sha256=sha(target),
                  target_hex=target.hex(), placed_sha256=placed, relocations=rows,
                  helper_hex=helper.hex(), helper_sha256=sha(helper), masked_matches=twins,
                  caller=dict(fde=fdes[caller], slot=slot, setup=setup.hex(), call=call.hex()),
                  **metrics)
    data = dict(target_sha256=DIGEST, records=[record])
    for file, payload in [("census.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()),
                          ("bodies.bin", body)]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / file).write_bytes(payload)
        assert (HERE / file).read_bytes() == payload
        print(file, sha(payload))
    print("RE-004 #115", DIGEST, "0x3c4a8c0 235/238 raw, 238/238 placed")
    print("0x4556d70 289/289 raw, no extra credit. CFI, GOT caller, unique FDE, 5 mutations PASS")


if __name__ == "__main__":
    main()
