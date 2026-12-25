"""Compile-only evidence for the action payload caller. No target image is read."""
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from extract import CARGO, ROOT, Object, archive, fields, require, sha, u32

BASE = HERE.parents[1] / "RE-005-node115-action-serialize-dispatch"
EARLY = HERE.parents[1] / "RE-009-node115-abci-action-payload"
RUST = BASE / "action_serialize.rs"
PREVIOUS = EARLY / "payload.rs"
CODE = HERE / "envelope.rs"
ARCHIVE = HERE / "envelope.elf.hex"
LENGTH = 851


def compose():
    # The prefix of the MIT serializer contains the complete enum and its payload witnesses.
    # Extern declarations require an unsafe block. No external implementation is supplied.
    source = RUST.read_text().split("/// Named MessagePack")[0].replace("#![forbid(unsafe_code)]", "")
    source += """
pub fn encode_compact(action: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(action)
}
"""
    dispatch = PREVIOUS.read_text().split("#[inline(never)]\npub fn payload")[0]
    require(dispatch.count("fn special(") == 1 and dispatch.count("Action::") == 92, "enum arms")
    return source + dispatch.replace("fn special(", "#[inline(always)]\nfn special(") + CODE.read_text()


def frame(obj, name, table):
    data = obj.bytes(".eh_frame")
    refs = fields(obj, ".eh_frame")
    text, = [r for r in refs if r["section"] == name]
    lsda, = [r for r in refs if r["section"] == table]
    start = text["offset"] - 8
    cie = start + 4 - u32(data, start + 4)
    fde = data[start:start + 4 + u32(data, start)]
    common = data[cie:cie + 4 + u32(data, cie)]
    personality, = [r for r in refs if r["offset"] == cie + 19]
    selected = [personality, text, lsda]
    require([r for r in refs if (cie <= r["offset"] < cie + len(common)
             or start <= r["offset"] < start + len(fde))] == selected, "unwind RELA")
    require(all(r["kind"] == 2 and r["addend"] == r["value"] == 0 and
                u32(data, r["offset"]) == 0 for r in selected), "PC32 unwind references")
    require(personality["symbol"] == "DW.ref.rust_eh_personality" and
            len(common) == 32 and common[8:13] == b"\x01zPLR" and
            lsda["offset"] == start + 17 and fde[16] == 4 and u32(fde, 12) == LENGTH,
            "CIE/FDE ownership")
    ref, = fields(obj, personality["section"])
    require(ref["symbol"] == "rust_eh_personality" and ref["kind"] == 1 and
            ref["offset"] == ref["addend"] == ref["value"] == 0, "personality slot")
    return dict(cie_offset=cie, fde_offset=start, cie=common.hex(), fde=fde.hex(),
                references=selected, personality=ref)


def extract(paths):
    (obj, name), = [hit for path in paths for hit in Object(path).candidates("8envelope17h", LENGTH, 0)]
    require(obj.blob[:6] == b"\x7fELF\x02\x01" and u32(obj.blob, 16) == (62 << 16 | 1), "x86-64 ET_REL")
    sec = obj.secs[obj.names[name]]
    data = obj.bytes(name)
    require(sec["flags"] == 6 and sec["size"] == len(data) == LENGTH, "whole STT_FUNC")
    refs = fields(obj, name)
    for r in refs:
        i = r["offset"]
        op = {2: b"\x48\x8d\x05", 4: b"\xe8", 9: b"\xff\x15"}.get(r["kind"])
        require(op and data[i-len(op):i] == op and data[i:i+4] == bytes(4) and
                r["value"] == 0 and r["addend"] == -4, "unplaced call or table")
        r["width"] = 4
    jump = ".rodata." + name[6:]
    table = ".gcc_except_table." + name[6:]
    require(refs[0]["section"] == jump and refs[0]["kind"] == 2 and refs[0]["offset"] == 53 and
            obj.secs[obj.names[jump]]["flags"] == 2 and obj.bytes(jump) == bytes(4*92), "jump table")
    rows = fields(obj, jump)
    require(len(rows) == 92 and
            all(r["kind"] == 2 and r["offset"] == i*4 and r["section"] == name and
                r["value"] == 0 and 0 <= r["addend"]-r["offset"] < LENGTH for i, r in enumerate(rows)),
            "92 genuine PC32 table references")
    require(".rela" + table not in obj.names and obj.secs[obj.names[table]]["flags"] == 2,
            "plain LSDA data")
    return obj.blob, dict(section=name, elf_sha256=sha(obj.blob), elf_bytes=len(obj.blob),
                          source_offset=sec["offset"], source_body_sha256=sha(data),
                          source_input_sha256=sha(compose().encode()), relocations=refs,
                          rela_offset=obj.secs[obj.names[".rela"+name]]["offset"],
                          table_rela_offset=obj.secs[obj.names[".rela"+jump]]["offset"],
                          table_offset=obj.secs[obj.names[jump]]["offset"],
                          table_addends=[r["addend"] for r in rows],
                          lsda_offset=obj.secs[obj.names[table]]["offset"],
                          source_lsda=obj.bytes(table).hex(), unwind=frame(obj, name, table))


def reparse(raw):
    with TemporaryDirectory() as folder:
        path = Path(folder) / "envelope.o"
        path.write_bytes(raw)
        return extract([path])[1]


def main():
    op, folder = sys.argv[1:]
    root = Path(folder)
    if op == "compose":
        (root / "main.rs").write_text(compose())
        return
    raw, row = extract(root.glob("probe.probe.*.rcgu.o"))
    (root / "selected.o").write_bytes(raw)
    print("Envelope", row["elf_sha256"], row["source_body_sha256"], row["section"])
    if op == "export":
        ARCHIVE.write_text(raw.hex() + "\n")
    else:
        require(op == "check" and bytes.fromhex(ARCHIVE.read_text()) == raw, "object replay")


if __name__ == "__main__":
    main()
