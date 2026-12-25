"""Post-comparison control against the separate group-check archive. No input to placement."""
import hashlib
import json
import lzma
from pathlib import Path

P = Path(__file__).resolve().parent
ARCHIVE = Path("research/work-items/RE-009-i3910-group-check/measurements.json.xz")
PIN = "f9169712fbfe7f0bc95b3a4ded73c2b7bef1ac94395271a9967a7c9b8858b03b"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def pad(sites, at):
    matches = [p for start, length, p, _ in sites if start <= at < start+length]
    require(len(matches) == 1, "uncovered or repeated call")
    return matches[0]


def check():
    archive = ARCHIVE.read_bytes()
    require(hashlib.sha256(archive).hexdigest() == PIN, "group archive digest")
    other = json.loads(lzma.decompress(archive))["direct"]["proof"]["0x1561530"]
    report = json.loads((P/"comparison.json").read_bytes())
    row, = [r for r in report["records"] if r["start"] == 0x1561530]
    require(row["compiled_code"] == other["code"] and other["unwind"] == "call-site-ranges",
            "group control code")
    here = row["sites"]
    old = other["frame"]["sites"]
    require(len(old) == 10 and len(here) == 14 and here == other["target_frame"]["sites"], "exception rows")
    require(row["compiled_metadata"][2][:2*row["lsda_logical_length"]] == other["target_frame"]["lsda"] and
            other["target_frame"]["lsda"] != other["frame"]["lsda"], "LSDA bytes")
    f = [f for f in row["fields"] if f["role"] == "duration"]
    require([r["instruction"] for r in f] == [0x164, 0x32c], "duration call offsets")
    print(report["target_sha256"], "Linux x86-64 #115")
    print(PIN, ARCHIVE)
    code = bytes.fromhex(row["compiled_code"])
    print(hashlib.sha256(code).hexdigest(), "equal unrelocated code", len(code), "B")
    for field, wanted in zip(f, (0x41b, 0x40d), strict=True):
        at = field["instruction"]
        require(code[at:at+2] == b"\xff\x15" and field["offset"] == at+2 and
                field["selected"] == report["evidence"]["roles"]["duration"], "call")
        require(pad(old, at+5) == 0 and pad(here, at+5) == wanted and [at, 6, wanted, 0] in here,
                "landing pad")
        print(f"+{at:#x} 6 B, group direct pad 0, joined and #115 pad +{wanted:#x}")
    print("PASS group has 10 sites, joined and #115 have 14 sites")


if __name__ == "__main__":
    check()
