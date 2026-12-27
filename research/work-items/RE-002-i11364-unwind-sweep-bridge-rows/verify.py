"""Two six-unit serializers missing unwind verdicts in the bridge scope audit."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402
from unwind_registry import compiled_frame, frame_digest, frame_sizes  # noqa: E402

SWEEP = HERE.parent / "RE-001-node115-unit-sweep"
STARTS = (0x5AFCC70, 0x5AFD6B0)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sections():
    doc = json.loads((SWEEP / "records.json").read_bytes())
    blob = (SWEEP / "bodies.bin").read_bytes()
    for va in STARTS:
        r, = [row for row in doc["records"] if row["start"] == va]
        offset = r["source_offset"]
        require(0 <= offset and va < r["end"] and offset + r["end"] - va <= len(blob),
                "object extent")
        body = blob[offset:offset + r["end"] - va]
        require(hashlib.sha256(body).hexdigest() == r["source_body_sha256"], "object bytes")
        yield va, r["symbol"].split("17h")[0], body, [(f["offset"], 4) for f in r["relocations"]]


def extract(folder):
    """Match the symbol as well as the bytes. Another type shares the UserUsd code."""
    wanted = list(sections())
    rows = {}
    for file in sorted(folder.glob("trading_state_encoders_bin-*.rcgu.o")):
        data = file.read_bytes()
        require(data.startswith(b"\x7fELF"), f"not an ELF object: {file.name}")
        obj = uc.Object(data)
        for names, section, offset, size in obj.functions():
            for va, name, body, fields in wanted:
                if size != len(body) or not any(n.startswith(name + "17h") for n in names):
                    continue
                require(va not in rows, "duplicate function")
                raw, relocations = obj.body(section, offset, size)
                require(raw == body and list(relocations) == fields, "wrong Rust section")
                frame = obj.frame(section, offset)
                require(frame and frame["lsda"] is None and frame["personality"] is None, "unexpected table")
                # Object.frame indexes FDEs by their initial_location relocation.
                index, pos, end, (cie, _), _ = obj._sites[section, offset]
                row = dict(start=va, symbol=name, cie=cie.hex(), cie_relocations=[],
                           fde=obj.section(index)[pos:end].hex(), lsda=None, lsda_relocations=[])
                require(not uc.differences(compiled_frame(row), frame), "record extraction")
                rows[va] = row
    require(set(rows) == set(STARTS), "missing function")
    return [rows[va] for va in STARTS]


def compare(rows):
    target = uc.load_target()
    lines = ["start\tpacket\tresult\trecord\tfde_bytes\tlsda_bytes\tsymbol"]
    for row, (va, name, body, fields) in zip(rows, sections(), strict=True):
        require((row["start"], row["symbol"]) == (va, name), "function identity")
        have, want = compiled_frame(row), target.frame(va)
        require(have["range"] == len(body) and uc.same_code(body, fields, target.body(va, len(body))),
                "unplaced code mismatch")
        require(not uc.differences(have, want), f"frame differs at {va:#x}")
        for i in range(len(have["cfa"])):
            cfa = bytearray(have["cfa"])
            cfa[i] ^= 1
            require(uc.differences(dict(have, cfa=bytes(cfa)), want) == ["cfa"], "CFA control")
        lines.append("\t".join(map(str, (f"{va:x}", SWEEP.name, "equal",
                                         frame_digest(have), *frame_sizes(have), name))))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path, help="fresh six-unit release/deps directory")
    args = parser.parse_args()
    rows = json.loads((HERE / "frames.json").read_bytes())
    if args.objects:
        require(extract(args.objects) == rows, "different rebuilt records")
    result = compare(rows)
    require(result == (HERE / "results.tsv").read_text(), "stale results")
    print(result, end="")
