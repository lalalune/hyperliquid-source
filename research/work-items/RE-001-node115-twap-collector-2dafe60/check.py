"""RE-001 #3906. Compare the TWAP parent and its two unwind paths."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

import capstone


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


P = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(P.parent / "RE-001-node115-last-row-2db01c0"))
spec = importlib.util.spec_from_file_location("last", Path(sys.path[0]) / "check.py")
last = importlib.util.module_from_spec(spec)
spec.loader.exec_module(last)
h, bp, u = last.h, last.bp, last.u
from vaults_registry_i3925 import load, upsert_windows

SRC, EV = str(P/"body.bin"), str(P/"comparison.json")
VA, CALLERS, TARGETS = last.CASES["wide"]
ROLES = ["dedup_by", "FromIterator", "shrink_to", "insertion_sort", "driftsort",
         "vec..Vec", "Resume", "VecDeque", "Resume"]


def inspect(directory, image):
    def parent(items):
        pair, = [v for k in items if "9from_rows17" in k for v in items[k]]
        return pair

    items = last.functions(directory/"250")
    f, obj = parent(items)
    control, alt = parent(last.functions(directory/"220"))
    frame = image.frame(VA)
    assert len(f.body) == frame["range"] == 271
    actual = image.body(VA, len(f.body))
    prior = json.loads(Path(last.EV).read_bytes())
    old, = prior["rejected"]
    assert old["start"] == VA and bytes.fromhex(old["target"]) == actual
    assert old["comparison"]["non_relocation_difference_offsets"][0] == 234
    assert prior["target_sha256"] == h.SHA256

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for va, sites in CALLERS.items():
        code = image.body(va, image.frame(va)["range"])
        row, = old["callers"]
        assert row["start"] == va and h.sha(code) == row["sha256"]
        assert [i.address for i in md.disasm(code, va)
                if i.mnemonic == "call" and i.op_str == hex(VA)] == sites
    helpers, fields = [], []
    for r, x, role, dest in zip(f.relocations, f.fields, ROLES, TARGETS, strict=True):
        name = x["symbol"]
        if not name:
            assert not x["value"]
            name, = [g.name for group in items.values() for g, o in group
                     if o is obj and g.index == x["section"]]
        assert role in name and r["addend"] == -4
        assert r["kind"] == (9 if dest in last.SLOTS else 4)
        fields.append(dict(r, symbol=name, destination=dest))
        if dest == last.RESUME:
            continue
        a = last.SLOTS.get(dest, dest)
        g, owner = items[name][0]
        assert _strict_all(t.body == g.body and t.relocations == g.relocations for t, _ in items[name]), name
        tf = image.frame(a)
        code = image.body(a, tf["range"])
        entry = dict(start=a, target_length=len(code), target_sha256=h.sha(code),
                     symbol=name, source_length=len(g.body), source_sha256=h.sha(g.body))
        if len(g.body) == len(code):
            entry.update(comparison=bp.compare(g.body, code, g.relocations),
                         unwind=u.cause(owner.frame(g.index, 0), tf))
        if role == "dedup_by":
            prev, = [v for v in prior["records"] if v["start"] == a]
            assert owner is obj and prev["source_body_sha256"] == h.sha(g.body)
            assert prev["target_body_sha256"] == h.sha(code)
            assert entry["comparison"]["relocation_qualified"] and entry["unwind"] == "equal"
            assert [a+r["offset"]+4+struct.unpack_from("<i", code, r["offset"])[0]
                    for r in g.relocations] == [last.FREE]*2
        helpers.append(entry)

    def accepts(code):
        return (len(code) == len(f.body) and bp.compare(f.body, code, fields)["relocation_qualified"]
                and all(VA+x["offset"]+4+struct.unpack_from("<i", code, x["offset"])[0]
                        == x["destination"] for x in fields))

    assert accepts(actual) and not accepts(actual[:-1]) and not accepts(actual+b"\x00")
    for delta in (-1, 1):
        assert not accepts(image.body(VA+delta, len(actual)))
    for i in range(len(actual)):
        bad = bytearray(actual)
        bad[i] ^= 1
        assert not accepts(bad)
    compiled = obj.frame(f.index, 0)
    assert u.differences(compiled, frame) == ["cfa"]
    assert compiled["cfa"] == frame["cfa"]+bytes(4)
    assert old["source_lsda"] != frame["lsda"].hex() == old["target_lsda"]
    assert len(control.body) == 277 and not accepts(control.body)
    assert control.body[-6:] == bytes.fromhex("ff1500000000")
    assert control.relocations[-1]["offset"] == 273
    assert "panic_in_cleanup" in control.fields[-1]["symbol"]
    assert u.cause(alt.frame(control.index, 0), frame) == "range"
    return f.body, dict(target_sha256=h.SHA256, start=VA, end=VA+len(actual), callers=old["callers"],
                        symbol=f.name, target_hex=actual.hex(), target_body_sha256=h.sha(actual),
                        source_body_sha256=h.sha(f.body), comparison=bp.compare(f.body, actual, fields),
                        relocations=fields, helpers=helpers, fde=frame["fde"], cie=frame["cie"].hex(),
                        target_cfa=frame["cfa"].hex(), source_cfa=compiled["cfa"].hex(),
                        lsda=frame["lsda"].hex(), lsda_va=frame["lsda_va"],
                        control=dict(threshold=220, body=control.body.hex(), fields=control.relocations,
                                     symbols=[x["symbol"] for x in control.fields]))


def register(doc):
    key = "node115-twap-collector-2dafe60"
    for w in load()["windows"]:
        if w["target"] == "node115" and w["start"] < doc["end"] and w["end"] > VA:
            assert w["id"] == key
    row = dict(id=key, target="node115", component="foundation", start=VA, end=doc["end"],
               evidence=EV, source_kind="Rust 1.95.0 ThinLTO L1Map collector",
               label="L1Map last-value collector for 128-byte TWAP rows (0x2dafe60)",
               boundary_basis="FDE, complete STT_FUNC, two calls, destinations and landing pads",
               source=dict(path=SRC, encoding="binary", offset=0, length=doc["end"]-VA,
                           body_sha256=doc["source_body_sha256"]),
               target_body_sha256=doc["target_body_sha256"],
               relocations=dict(path=EV, pointer=["relocations"]))
    upsert_windows([row], shard="research/byte-windows/fp-foundation.json",
                   evidence={p: h.sha(Path(p).read_bytes()) for p in (SRC, EV)})


if __name__ == "__main__":
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])
    assert Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    node = h.Node()
    assert _strict_all(node.pointers[k] == v for k, v in last.SLOTS.items())
    image = u.Image(node.data, u.TARGET_NAMES)
    body, doc = inspect(Path(sys.argv[1]), image)
    assert (body, doc) == inspect(Path(sys.argv[2]), image)
    print("Linux x86-64 #115", h.SHA256)
    for name, data in [(SRC, body), (EV, (json.dumps(doc, indent=1)+"\n").encode())]:
        if "--write" in sys.argv:
            Path(name).write_bytes(data)
        assert Path(name).read_bytes() == data
        print(name, h.sha(data))
    c = doc["comparison"]
    print(hex(VA), len(body), c["raw_equal_bytes"], c["equal_non_relocation_bytes"], doc["lsda"])
    for x in doc["helpers"]:
        print(hex(x["start"]), x["source_length"], x["target_length"],
              x.get("comparison", {}).get("relocation_qualified"), x.get("unwind"))
    print("Two builds agree. Shift, end, bit, prior LSDA and 277-byte controls passed.")
    if "--register" in sys.argv:
        register(doc)
