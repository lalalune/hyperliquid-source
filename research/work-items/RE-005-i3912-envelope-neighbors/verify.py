"""#3912. Check complete node #115 FDEs against untouched Rust objects."""
import json
from pathlib import Path
import struct
import sys

from extract import CARGO, ERROR, HERE, METHODS, ROOT, archive, path_for, reparse, require, sha, u32
import action_wire_signing_digest_115 as model
from byte_progress import compare
from elf_index import unwind_index

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# start, end, .eh_frame record, CIE, raw agreement, display name
PIN = {
    "prefix": (0x36ac200, 0x36ac41c, 0xe01658, 0xca6ed8, 521, "Mempool signed-prefix identification"),
}
# Each displacement is a compiler relocation, with the SHN_UNDEF/section
# symbol checked independently of the target's direct destination or GOT slot.
CALLS = {
    "prefix": [
        (0x41, "drop_in_place$LT$probe..status..Error$GT$", None, 0x38f6320),
        (0x154, "tiny_keccak..Hasher$GT$6update17h", 0x64e0148, 0x5cda910),
        (0x16d, "memcpy", 0x64df508, "memcpy"),
        (0x17e, "tiny_keccak..Hasher$GT$8finalize17h", 0x64e0150, 0x5cdad40),
        (0x1ac, "recover", 0x64e0ad8, 0x1536a90),
    ],
}
CALLERS = {"prefix": [(0x2af8be0, 0x4e7, 0x64e7518)]}


def relative(va, data, off):
    return va + off + 4 + struct.unpack_from("<i", data, off)[0]


def read(img, va, size):
    start = img.offset(va)
    require(img.offset(va + size - 1) == start + size - 1, "mapped span")
    return img.blob[start:start + size]


def frames(img):
    _, header = unwind_index(img.blob)
    index = {(r["start"], r["fde"]) for r in header}
    need = {row[0] for row in PIN.values()}
    _, rows = model.eh_frame_records(img.blob, img.sections)
    result = {}
    for r in rows:
        if r["start"] in need and (r["start"], r["fde"]) in index:
            require(r["start"] not in result, "duplicate indexed FDE")
            result[r["start"]] = r
    require(result.keys() == need, "missing indexed FDE")
    return result


def body(img, start):
    lo, hi = img.exact_fde(start)
    text = img.named[".text"]
    require(text["address"] <= lo < hi <= text["address"] + text["size"], ".text FDE")
    return read(img, lo, hi - lo)


def unwind(img, row, obj):
    unit = obj["unit"]
    start, end, addr, common, _, _ = PIN[unit]
    require(row["start"] == start and row["end"] == end and row["fde"] == addr
            and row["cie"] == common and not row.get("lsda"), "native frame ownership")
    fde = read(img, addr, u32(read(img, addr, 4), 0) + 4)
    cie = read(img, common, u32(read(img, common, 4), 0) + 4)
    source = bytes.fromhex(obj["unwind"]["fde"])
    require(addr + 4 - u32(fde, 4) == common and relative(addr - 4, fde, 8) == start
            and u32(fde, 12) == end - start, "FDE links")
    require(cie == bytes.fromhex(obj["unwind"]["cie"]) and
            fde[:4] == source[:4] and fde[12:] == source[12:], "all CFI")
    return dict(**row, encoded_fde=fde.hex(), encoded_cie=cie.hex())


def calls(img, unit, refs, target, imports):
    start = PIN[unit][0]
    links = img.relative()
    seen = []
    for ref, (off, token, slot, dest) in zip(refs, CALLS[unit], strict=True):
        label = ref["symbol"] or ref["section"]
        kind = 9 if slot else 4
        require(ref["offset"] == off and ref["kind"] == kind and
                ref["width"] == 4 and ref["addend"] == -4 and ref["value"] == 0 and
                (label == token if token in ("memcpy", "recover") else token in label),
                "ELF call identity")
        op = b"\xff\x15" if slot else b"\xe8"
        va = relative(start, target, off)
        require(target[off-len(op):off] == op and va == (slot or dest), "call operand")
        if slot:
            value = links.get(slot, imports.get(slot))
            require(value == dest, "resolved GOT destination")
        hi = None if isinstance(dest, str) else img.exact_fde(dest)[1]
        seen.append(dict(offset=off, call_va=start+off-len(op), destination=dest,
                         destination_end=hi, slot=slot, symbol=token))
    return seen


def caller(img, unit, code, entry, offset, slot):
    op = b"\xff\x15" if slot else b"\xe8"
    dest = PIN[unit][0]
    require(code[offset:offset+len(op)] == op and
            relative(entry, code, offset+len(op)) == (slot or dest), "upstream operand")
    if slot:
        require(img.relative()[slot] == dest, "upstream GOT")
    return dict(start=entry, end=entry+len(code), body_sha256=sha(code),
                call=entry+offset, slot=slot, destination=dest)


def verify(img, indexed, imports, unit, raw):
    row = reparse(unit, raw)
    start, end, _, _, expected_raw, _ = PIN[unit]
    off = row["source_offset"]
    source = raw[off:off+end-start]
    target = body(img, start)
    refs = row["relocations"]
    result = compare(source, target, refs)
    require(result["raw_equal_bytes"] == expected_raw and result["relocation_qualified"] and
            result["non_relocation_bytes"] == end-start-4*len(refs), "complete fixed bytes")
    return dict(**row, id=f"node115-fp-action-wire-envelope-{unit}-{start:x}",
                start=start, end=end, target_body_sha256=sha(target), comparison=result,
                calls=calls(img, unit, refs, target, imports),
                callers=[caller(img, unit, body(img, a), a, off, slot) for a, off, slot in CALLERS[unit]],
                native_unwind=unwind(img, indexed[start], row))


def replay():
    require(PIN.keys() == METHODS.keys() == CALLERS.keys() == CALLS.keys(), "method inventory")
    img = model.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    indexed, imports = frames(img), model.glob_dat_names(img)
    files = [ERROR, HERE / "build.sh", *(root / f"Cargo.{ext}" for root in CARGO for ext in ("toml", "lock"))]
    rows = [verify(img, indexed, imports, unit, bytes.fromhex(path_for(unit).read_text())) for unit in METHODS]
    return dict(target_sha256=SHA, inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files},
                records=rows)


def main():
    actual = replay()
    path = HERE / "records.json"
    if sys.argv[1:] == ["--export"]:
        path.write_bytes(archive(actual))
    else:
        require(not sys.argv[1:] and archive(actual) == path.read_bytes(), "packet replay")
    for row in actual["records"]:
        print(row["unit"], hex(row["start"]), row["comparison"], len(row["calls"]), "checked calls")


if __name__ == "__main__":
    main()
