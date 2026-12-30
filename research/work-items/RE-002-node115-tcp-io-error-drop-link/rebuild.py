"""Verify the anyhow io::Error object's complete drop routine at 0x4ecdcc0."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA = 0x4ecdcc0
TABLE = 0x649e4d8
PROBE = HERE.parent / "RE-012-node115-lz4-timing"
OLD = HERE.parent / "RE-002-node115-tokio-tcp-anyhow-front-link/linked-comparison.json"
INPUTS = {
    OLD: "16b97c5e07e6ee42703cdd5c82d26cb04dfb3d593edf3b7f39b6c53a2e20cc4c",
    PROBE / "Cargo.lock": "665b94292a68576201341e992b994a4b066c165606d949724c17244ead8044b7",
    PROBE / "Cargo.toml": "f632eff1abd348aeb6ee41b3d7a7be091e6c6baf271d9aee12932bc34474f0a2",
    PROBE / "src/main.rs": "a5d77b80926cf7936463ff702e0ebc918ce0f92316f605a2b4f4cdce76f2c3cd",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def differences(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def objects(directory):
    """Select by function extent and compiler relocation targets before comparison."""
    for path in sorted(directory.glob("lz4_timing-*.lz4_timing.*.rcgu.o")):
        blob = path.read_bytes()
        elf = ELFFile(io.BytesIO(blob))
        assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
        symbols = elf.get_section_by_name(".symtab")
        for sym in symbols.iter_symbols():
            if not re.fullmatch(r"_ZN6anyhow5error11object_drop17h[0-9a-f]{16}E", sym.name):
                continue
            if sym["st_info"]["type"] != "STT_FUNC" or sym["st_size"] != 101:
                continue
            text = elf.get_section(sym["st_shndx"])
            assert text.name == ".text." + sym.name and sym["st_value"] == 0
            assert text["sh_size"] == 101 and text["sh_flags"] & 4
            relas = elf.get_section_by_name(".rela" + text.name)
            assert relas["sh_info"] == sym["st_shndx"] and relas.is_RELA()
            fields = []
            for rel in relas.iter_relocations():
                target = symbols.get_symbol(rel["r_info_sym"])
                name = target.name or elf.get_section(target["st_shndx"]).name
                fields.append([rel["r_offset"], rel["r_info_type"], name, rel["r_addend"]])
            lsda = elf.get_section_by_name(".gcc_except_table." + sym.name).data()
            yield path.name, sym.name, text.data(), fields, lsda


def rebuild(directory):
    for path, digest in INPUTS.items():
        assert sha(path.read_bytes()) == digest
    old = json.loads(OLD.read_bytes())
    assert old["target_sha256"] == TARGET
    prior, = [r for r in old["proof"]["priors"] if r["start"] == VA]
    failed = old["proof"]["rejected"]
    assert failed["start"] == VA and failed["id"] == prior["id"]
    for path, digest in old["pins"].items():
        assert sha((ROOT / path).read_bytes()) == digest
    archive = bytes.fromhex((ROOT / prior["source"]["path"]).read_text(encoding="utf-8"))
    records = json.loads((ROOT / prior["evidence"]).read_bytes())["records"]
    for source, index, size in [(prior["source"], 41, 95), (failed["source"], 27, 101)]:
        pos = source["offset"]
        assert (pos, size) == (records[index]["source_offset"], records[index]["source_size"])
        assert sha(archive[pos:pos+size]) == source["body_sha256"] == records[index]["source_body_sha256"]

    selected = []
    other = []
    for member, symbol, raw, fields, lsda in objects(directory):
        names = [r[2] for r in fields]
        if not any("std..io..error..Error" in name for name in names):
            other.append(dict(symbol=symbol, sha256=sha(raw), fields=fields, code=raw.hex()))
            continue
        assert names[1] == names[3] and "std..io..error..Error" in names[1]
        assert "lazy_lock..LazyLock" in names[0] and names[2] == names[5] == "_rjem_sdallocx"
        assert names[4].endswith("panic_in_cleanup") and names[6] == "_Unwind_Resume"
        selected.append((member, symbol, raw, fields, lsda))
    (member, symbol, raw, fields, lsda), = selected
    assert [(p, k, a) for p, k, _, a in fields] == [
        (f["offset"], f["kind"], f["addend"]) for f in records[27]["relocations"]]
    assert len(fields) == 7 and len(lsda) == 28
    pos = failed["source"]["offset"]
    prev = archive[pos:pos+101]
    assert differences(prev, raw) == [23, 58]
    for p in (22, 57):
        assert prev[p:p+4].hex() == "488b7b38" and raw[p:p+4].hex() == "488d7b38"

    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(data) == TARGET
    by_name = {s["name"]: s for s in sections(data)}
    text = by_name[".text"]
    bias = text["offset"] - text["address"]
    dyn = by_name[".rela.dyn"]
    entries = struct.iter_unpack("<QQq", data[dyn["offset"]:dyn["offset"]+dyn["size"]])
    slots = {p: a for p, info, a in entries if TABLE <= p < TABLE + 48 and info == 8}
    dispatch = [slots[TABLE+8*i] for i in range(6)]
    assert dispatch == [VA, 0x4ecdca0, 0x4ecdf30, 0x4ecdfc0, 0x4ece0b0, 0x4ecdee0]
    cie, frames = eh_frame_records(data)
    frame, = [f for f in frames if f["start"] == VA]
    assert frame["fde"] == failed["fde"] and frame["end"] == VA + len(raw)
    assert cie[frame["cie"]]["augmentation"] == "zPLR"
    table = by_name[".gcc_except_table"]
    start = frame["lsda"] - table["address"]
    assert 0 <= start <= table["size"] - len(lsda)
    start += table["offset"]
    assert data[start:start+len(lsda)] == lsda

    # Recompute each destination from the other bodies in the prior negative replay.
    support = dict(failed["witness"]["support"])
    limits = {f["start"]: f["end"] for f in frames}
    linked = bytearray(raw)
    previous = bytearray(prev)
    predictions = []
    for p, kind, name, addend in fields:
        assert kind in (4, 9) and addend == -4 and raw[p:p+4] == bytes(4)
        destinations = set()
        for address, operand in support[p]:
            assert address not in dispatch and 0 < operand <= limits[address] - address - 4
            at = address + operand
            if kind == 4:
                assert data[bias+at-1] in (0xe8, 0xe9)
            else:
                assert data[bias+at-2:bias+at] in (b"\xff\x15", b"\xff\x25")
            destinations.add(at + 4 + struct.unpack_from("<i", data, bias+at)[0])
        destination, = destinations
        predictions.append([p, kind, None, destination, addend])
        for buf in (linked, previous):
            struct.pack_into("<i", buf, p, destination + addend - VA - p)
    assert predictions == failed["fields"] and previous.hex() == failed["image"]
    target = data[VA+bias:frame["end"]+bias]
    assert differences(previous, target) == [23, 58]
    assert linked == target and sha(linked) == prior["target_body_sha256"]
    controls = []
    for p, kind, _, dest, addend in predictions:
        bad = linked.copy()
        struct.pack_into("<i", bad, p, dest + 8 + addend - VA - p)
        assert bad != target
        controls.append([p, sha(bad), differences(bad, target)])
    for i in range(len(linked)):
        bad = linked.copy()
        bad[i] ^= 1
        assert bad != target
    record = dict(id=prior["id"], start=VA, end=frame["end"], dependency="vendored-crates",
                  component="transport", offset=0, length=len(linked), sha256=sha(linked),
                  unlinked_sha256=sha(raw), prior_sha256=prior["source"]["body_sha256"],
                  source_symbol=symbol, member=member, before_raw_equal_bytes=len(raw)-len(differences(raw, target)),
                  controls=controls, source_corruptions=len(raw), fields=fields, predictions=predictions)
    report = dict(target_sha256=TARGET, inputs={str(p.relative_to(ROOT)): v for p, v in INPUTS.items()},
                  records=[record], prior=prior, rejected=failed, other_sections=other,
                  table=TABLE, dispatch=dispatch, frame=frame, lsda=lsda.hex())
    print(TARGET, member, symbol)
    print("Compiler", sha(raw), record["before_raw_equal_bytes"], "of", len(raw))
    print("Linked", sha(linked), len(linked), "bytes, no masks, 28 LSDA bytes checked separately")
    print("Rejected lengths 95 vs 101, previous 99/101 at 23 and 58, 7 shifts and 101 bit flips")
    return {"compiler-code.bin": raw, "linked-code.bin": bytes(linked),
            "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Run Python with assertions enabled")
    for name, blob in rebuild(args.objects).items():
        if args.write:
            (HERE / name).write_bytes(blob)
        assert (HERE / name).read_bytes() == blob, name
        print(sha(blob), name)
