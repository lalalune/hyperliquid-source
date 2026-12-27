"""Name E in the anyhow object_downcast FDE twins of 0x14cba20 from the TypeId each one compares (MIT).

  python3 relabel.py            print every twin, its TypeId constant and E; check the shard labels
  python3 relabel.py --write    rewrite those labels in research/byte-windows/fde-twins-foundation.json

object_downcast::<E> compares its TypeId argument with the 16-byte constant TypeId::of::<E>() that its
rip-relative operand at +8 points to. typeids.txt holds TypeId::of::<T>() for std types, printed by probe/
built with rustc 1.95.0. A constant not in typeids.txt is reported as not identified.
RE-002-i11389-anyhow-errorvtable-types later named three of those from their ErrorVTables; its labels stand
when the type_id method of the named type's dyn Error vtable returns the TypeId compared here.
"""
import importlib.util, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHARD = ROOT / "research/byte-windows/fde-twins-foundation.json"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
CANON = 0x14cba20
SUFFIX = " [FDE twin of 0x14cba20; relocation destinations unverified]"
OLD = "anyhow object_downcast for timestamp errors (0x14cba20)" + SUFFIX
BODY = bytes.fromhex("f30f6f06660f7405")
TYPE_ID = bytes.fromhex("4889f80f1005"), bytes.fromhex("0f1107c3")
TYPES = HERE.parent / "RE-002-i11389-anyhow-errorvtable-types"


def image():
    from elftools.elf.elffile import ELFFile
    f = TARGET.open("rb")
    segs = [s for s in ELFFile(f).iter_segments() if s["p_type"] == "PT_LOAD"]

    def rd(va, n):
        for s in segs:
            if s["p_vaddr"] <= va < s["p_vaddr"] + s["p_filesz"]:
                f.seek(s["p_offset"] + va - s["p_vaddr"])
                return f.read(n)
        raise ValueError(hex(va))
    return rd


def label_for(const, tid, names):
    if tid in names:
        return "anyhow object_downcast::<%s> (TypeId::of at %#x)%s" % (names[tid], const, SUFFIX)
    return "anyhow object_downcast, E not identified (TypeId %s at %#x)%s" % (tid, const, SUFFIX)


def vtable_labels(rd, rows=None):
    """Window id -> (TypeId returned by E's own Error::type_id, label) for the ErrorVTables that packet names."""
    spec = importlib.util.spec_from_file_location("anyhow_errorvtable_relabel", TYPES / "relabel.py")
    packet = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(packet)
    labels, out = packet.wanted(), {}
    for r in rows or json.loads((TYPES / "types.json").read_text()):
        if "E" not in r:
            continue
        ids = set()
        for m in r["dyn_error_methods"]:
            va = int(m["addr"], 16)
            body = rd(va, 14)
            if body.startswith(TYPE_ID[0]) and body.endswith(TYPE_ID[1]):
                ids.add(rd(va + 10 + struct.unpack("<i", body[6:10])[0], 16).hex())
        tid, = ids
        out[r["slot_windows"]["object_downcast"]] = tid, labels[r["slot_windows"]["object_downcast"]]
    return out


def main(write):
    rd = image()
    later = vtable_labels(rd)
    names = dict(l.split(" ", 1) for l in (HERE / "typeids.txt").read_text().splitlines() if l.strip())
    doc = json.loads(SHARD.read_text())
    # Later packets placed the operands of some twins and named E themselves; their rows keep the row checked here.
    windows = doc["windows"] if write else as_registered(doc["windows"], "RE-001-node115-foundation-fde-twins")
    rows = [w for w in windows if w["id"].startswith("node115-fde-twin-") and "object_downcast" in w["label"]
            and w["label"].endswith(SUFFIX)]
    canon = rd(CANON, 33)
    const = CANON + 12 + struct.unpack("<i", canon[8:12])[0]
    print("canonical %#x compares %s = %s" % (CANON, rd(const, 16).hex(), names.get(rd(const, 16).hex(), "?")))
    named = bad = 0
    for w in sorted(rows, key=lambda w: w["start"]):
        body = rd(w["start"], w["end"] - w["start"])
        assert body[:8] == BODY and w["end"] - w["start"] == 33, w["id"]
        c = w["start"] + 12 + struct.unpack("<i", body[8:12])[0]
        tid = rd(c, 16).hex()
        new = label_for(c, tid, names)
        if w["id"] in later:
            assert tid not in names and later[w["id"]][0] == tid, w["id"]
            new = later[w["id"]][1]
        named += tid in names
        if w["label"] != new:
            bad += 1
            if write:
                w["label"] = new
        print("%#x %s %s" % (w["start"], tid, names.get(tid, "not identified")))
    print("%d twins, %d E named from typeids.txt, %d not identified" % (len(rows), named, len(rows) - named))
    if write:
        SHARD.write_text(json.dumps(doc, separators=(",", ":")) + "\n")
        print("rewrote %d labels" % bad)
    elif bad:
        print("%d shard labels differ from the TypeId reading" % bad)
        return 1
    else:
        print("all shard labels agree with the TypeId reading")
    return 0


if __name__ == "__main__":
    sys.exit(main("--write" in sys.argv[1:]))
