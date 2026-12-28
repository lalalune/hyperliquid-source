"""Scan, check, and with --apply set, the library owner of node 115 windows tagged rust-core whose legacy symbol
names a trait impl that a crate other than core defines."""
import json, re, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SYSROOT = ("core", "alloc", "std")
LEGACY_IMPL = re.compile(r"_ZN\d+_((?:\$LT\$)+)([a-z_][0-9a-z_]*)\.\.(.*?)\$u20\$as\$u20\$([a-z_][0-9a-z_]*)\.\.")
STYLES = ({"separators": (",", ":")}, {"indent": 1}, {"indent": 2}, {"separators": (",", ":"), "ensure_ascii": False},
          {"indent": 1, "ensure_ascii": False}, {"indent": 2, "ensure_ascii": False})


def impl_crate(label):
    """Crate that holds the impl `<A as B>` named by a legacy symbol in the label. By the orphan rule the impl is
    in the crate of A or of B: As crate when A is not a sysroot type, otherwise Bs crate. For a nested
    `<<A as B>::f::C as D>` the innermost self type root A decides. drop_in_place glue is left out."""
    if "drop_in_place" in label:
        return None, None
    m = LEGACY_IMPL.search(label)
    if not m:
        return None, None
    self_root, trait_root = m.group(2), m.group(4)
    crate = self_root if self_root not in SYSROOT else trait_root
    return crate, m.group(0)


def registries():
    yield ROOT / "research/byte-windows.json"
    yield from sorted((ROOT / "research/byte-windows").glob("*.json"))


def scan():
    for path in registries():
        for w in json.loads(path.read_text(encoding="utf-8")).get("windows", []):
            if w.get("target") != "node115" or w.get("dependency") != "rust-core":
                continue
            crate, sym = impl_crate(w["label"])
            if crate and crate != "core":
                print("%s\t%s\t%#x\t%#x\t%d\t%s\t%s" % (path.relative_to(ROOT), w["id"], w["start"], w["end"],
                      w["end"] - w["start"], crate, sym[:96]))


def main(argv):
    if "--scan" in argv:
        return scan()
    doc_rows = json.loads((PACKET / "owners.json").read_text(encoding="utf-8"))
    rows = doc_rows["corrections"]
    wanted = {r["id"]: r for r in rows}
    if len(wanted) != len(rows):
        raise ValueError("duplicate id")
    seen, changed, size = set(), 0, 0
    for path in registries():
        text = path.read_text(encoding="utf-8")
        doc = json.loads(text)
        tail = text[len(text.rstrip()):]
        style = next((s for s in STYLES if json.dumps(doc, **s) + tail == text), None)
        dirty = False
        for window in doc.get("windows", []):
            row = wanted.get(window.get("id"))
            if not row:
                continue
            if window["target"] != "node115" or window["start"] != int(row["start"], 16) or window["end"] != int(row["end"], 16):
                raise ValueError(row["id"] + ": extent differs")
            crate, sym = impl_crate(window["label"])
            if crate != row["crate"] or not sym.startswith(row["symbol_prefix"]):
                raise ValueError(row["id"] + ": label does not name the impl in " + row["crate"])
            if row["id"] in seen:
                raise ValueError(row["id"] + ": registered twice")
            seen.add(row["id"])
            size += window["end"] - window["start"]
            if window.get("dependency") != row["to"]:
                if "--apply" not in argv:
                    raise ValueError(row["id"] + ": registered owner is " + str(window.get("dependency")))
                if window.get("dependency") != row["from"]:
                    raise ValueError(row["id"] + ": unexpected owner " + str(window.get("dependency")))
                if style is None:
                    raise ValueError(path.name + ": unknown formatting")
                window["dependency"] = row["to"]
                dirty = True
                changed += 1
        if dirty:
            path.write_text(json.dumps(doc, **style) + tail, encoding="utf-8")
    missing = sorted(set(wanted) - seen)
    if missing:
        raise ValueError("not registered: " + ", ".join(missing))
    print("corrections=%d bytes=%d changed=%d" % (len(seen), size, changed))


if __name__ == "__main__":
    main(sys.argv[1:])
