"""RE-004 static, unmasked comparison for the TWAP quantity truncation leaf."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import node115_five_significant_digits as target

WINDOW_PREFIX = "node115-re004-floor-five-269d520"
FLAGS = ["rustc", "+1.95.0", "--edition", "2021", "-O", "--crate-type", "lib",
         "--emit", "obj", "-C", "overflow-checks=yes"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def build(src, obj, cie):
    subprocess.run([*FLAGS, src, "-o", obj], check=True)
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name("floor_five")
        index = sym["st_shndx"]
        sec = elf.get_section(index)
        require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL"
                and sym["st_info"]["type"] == "STT_FUNC"
                and sec.name == ".text.floor_five" and sym["st_value"] == 0
                and sym["st_size"] == sec["sh_size"], "incomplete function")
        body = sec.data()
        rel, = [s for s in elf.iter_sections() if s["sh_type"] in ("SHT_RELA", "SHT_REL")]
        entry, = rel.iter_relocations()
        frame = elf.get_section_by_name(".eh_frame").data()
        require(rel.name == ".rela.eh_frame" and entry["r_offset"] == 32
                and entry["r_info_type"] == 2 and entry["r_addend"] == 0
                and elf.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"])["st_shndx"] == index,
                "unexpected relocations")
        require(frame[:24] == cie and struct.unpack_from("<IIII", frame, 24)
                == (20, 28, 0, len(body)) and frame[40:] == bytes(8), "unexpected CFI")
        return body, frame


def exact(body, raw):
    metrics = byte_progress.compare(body, raw, [])
    require(metrics["raw_equal"], "raw mismatch")
    return metrics


def census():
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "wrong compiler")
    data = target.TARGET.read_bytes()
    reference = target.checked_records(data)
    fn = reference["function"]
    raw = bytes.fromhex(fn["body_hex"])
    cie = bytes.fromhex(fn["frame"]["cie_bytes"])
    src = HERE / "floor.rs"
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        first, second = [build(src, Path(d) / name, cie) for name in ("a.o", "b.o")]
    require(first == second, "rebuild changed code or CFI")
    body, frame = first
    metrics = exact(body, raw)
    text = data[target.TEXT_OFFSET:target.TEXT_OFFSET + target.TEXT_END - target.TEXT_START]
    offset = text.find(body)
    require(offset == target.START - target.TEXT_START and text.find(body, offset+1) < 0,
            "missing or duplicate text encoding")
    controls = {}
    for name, bad in [("short", body[:-1]), ("threshold", body[:11] + bytes([body[11] ^ 1]) + body[12:]),
                      ("return", body[:-1] + b"\x00")]:
        try:
            exact(bad, raw)
        except ValueError as exc:
            controls[name] = str(exc)
        else:
            raise ValueError("accepted " + name)
    points = sorted({v for cell in reference["closed_form"]["cells"]
                     for v in (cell["start"], cell["end"]-1)})
    rows = target.decode(body)
    vectors = [[x, target.run(rows, x)[0]] for x in points]
    require(all(y == target.significant5(x)[1] for x, y in vectors), "boundary mismatch")
    record = dict(start=target.START, end=target.END, file_offset=fn["file_offset"],
                  body_sha256=sha(body), target_body_sha256=sha(raw), **metrics)
    result = dict(target=reference["target"], compiler=version, flags=FLAGS,
                  pyelftools=elftools.__version__, rust_sha256=sha(src.read_bytes()),
                  records=[record], builds=2, exact_text_occurrences=1,
                  target_frame=fn["frame"], object_eh_frame=frame.hex(),
                  direct_references=reference["direct_references"], controls=controls,
                  static_boundary_vectors=vectors)
    return body, result


def build_delta(records, bodies_sha, census_sha):
    row, = records
    folder = HERE.relative_to(ROOT)
    code, evidence = [str(folder / f) for f in ("bodies.bin", "census.json")]
    require(row["raw_equal"] and row["body_sha256"] == bodies_sha == target.BODY_HASH,
            "invalid floor body")
    window = dict(id=WINDOW_PREFIX, component="assets", target="node115",
                  label="Floor unsigned quantity to five significant decimal digits (0x269d520)",
                  start=row["start"], end=row["end"], target_body_sha256=row["target_body_sha256"],
                  source=dict(path=code, encoding="binary", offset=0, length=row["bytes"],
                              body_sha256=bodies_sha),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Complete #115 .eh_frame FDE and decoded leaf CFG, full rustc STT_FUNC",
                  evidence=evidence)
    return dict(windows=[window], evidence_sha256={code: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    code, doc = census()
    for name, payload in (("bodies.bin", code), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, "stale " + name)
    print("RE-004 #115", target.DIGEST, "builds", doc["builds"])
    print(doc["records"][0])
    print("static boundary vectors", len(doc["static_boundary_vectors"]), "controls", doc["controls"])
