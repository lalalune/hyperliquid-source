"""RE-010 #3924: central-layout copies of the exchange user-info lookup (users at +0x968), node #115.

The source is RE-010-i3924-exchange-user-info with only the users offset changed (0x14d8 -> 0x968). This script reuses
that packet's build and comparison code.

    verify.py            replay rebuilt.hex against both targets and check relocation destinations
    verify.py --build    rebuild ext.rs + main.rs with rustc 1.95.0 and check that the body equals rebuilt.hex
    verify.py --write    rebuild and rewrite rebuilt.hex, records.json and offline.log
"""
import argparse
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research" / "work-items" / "RE-010-i3924-exchange-user-info"
spec = importlib.util.spec_from_file_location("ui_base", BASE / "verify.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
B.HERE = HERE
B.TARGETS = [0x55e8c30, 0x55fea90]
TWINS = {0x55e8c30: 0x55e8cb0, 0x55fea90: 0x55feb10}
COMPONENT = "exchange"
LABEL = ("Exchange user-info lookup: users map at exchange+0x968 (IndexMap::get 0x4ef4480, not inlined), "
         "miss returns a LazyLock default row; central-layout copy (0x{:x})")


def destination(img, addr, off):
    """Absolute destination of the rel32 field at addr+off (field end + displacement)."""
    raw = bytes(img.blob[img.offset(addr + off):img.offset(addr + off) + 4])
    return addr + off + 4 + int.from_bytes(raw, "little", signed=True)


def check_destinations(img, rec, log):
    """Each relocation field must reach the same destination as in the registered +0x14d8 twin.

    The twin keeps the users offset in a 4-byte immediate at the same position, so every field sits at the same offset.
    """
    twin = TWINS[rec["start"]]
    bad = 0
    for r in rec["relocations"]:
        a = destination(img, rec["start"], r["offset"])
        b = destination(img, twin, r["offset"])
        bad += a != b
        log.append("  0x%x+0x%02x %-40s -> 0x%x  twin 0x%x -> 0x%x  %s" % (rec["start"], r["offset"], r["symbol"][-40:], a, twin, b, "same" if a == b else "DIFFERENT"))
    return bad


def records(img, log):
    body, recs = B.records_from_build(img, log)
    for r in recs:
        r["id"] = "node115-exchange-user-info-central-%x" % r["start"]
        r["label"] = LABEL.format(r["start"])
        r["component"] = COMPONENT
    return body, recs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    img = B.X.load_image()
    hexf, recf = HERE / "rebuilt.hex", HERE / "records.json"
    if a.build or a.write:
        log = []
        nb, nr = records(img, log)
        for r in nr:
            if check_destinations(img, r, log):
                raise SystemExit("relocation destinations differ at 0x%x" % r["start"])
        if a.write:
            hexf.write_text(nb.hex() + "\n")
            recf.write_text(json.dumps({"records": nr}, indent=1, sort_keys=True) + "\n")
            log.append("functions %d, bytes %d, raw-equal %d, non-relocation diffs 0" % (len(nr), B.SIZE * len(nr), sum(r["raw_equal_bytes"] for r in nr)))
            (HERE / "offline.log").write_text("\n".join(log) + "\n")
            print("\n".join(log))
            return 0
        if nb.hex() != hexf.read_text().strip():
            print("rebuild differs from rebuilt.hex")
            return 1
        print("rebuild equals rebuilt.hex")
    blob = bytes.fromhex(hexf.read_text().strip())
    recs = json.loads(recf.read_text())["records"]
    bad = B.replay(img, blob, recs)
    log = []
    for r in recs:
        bad += check_destinations(img, r, log)
    print("\n".join(log))
    print("relocation destinations equal to the +0x14d8 twins" if not bad else "FAIL")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
