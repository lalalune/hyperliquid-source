"""RE-001 #3906. Static full-function comparisons for last-value map collection."""
import json
from pathlib import Path
import struct
import sys

import capstone

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(P.parent / "RE-009-node115-abci-config-readers"))
import harness as h
import byte_progress as bp
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

SRC, EV = str(P / "bodies.bin"), str(P / "comparison.json")
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
SLOTS = {FREE: 0x635de30, PANIC: 0x1680cab, 0x64e8660: 0x4f413e0,
         0x64e8650: 0x4f408e0, 0x64e8648: 0x4f43910}
CASES = {
    "word": (0x2db01c0, {0x296a390: [0x296b62c, 0x296c61a]},
             [0x24d2f20, 0x26c9cd0, 0x23abc60, 0x64e8660, FREE, RESUME]),
    "addr": (0x2daff70, {0x273bb10: [0x273bbe8], 0x273bd20: [0x273bdf8]},
             [0x23180c0, 0x23b5a10, 0x24d2b00, 0x26cf880, 0x64e8650,
              0x2ddeea0, PANIC, 0x2dda1b0, RESUME, PANIC]),
    "wide": (0x2dafe60, {0x2b7d0a0: [0x2b7d549, 0x2b7e19f]},
             [0x2318d90, 0x23b1160, 0x24d8f30, 0x26c8c40, 0x64e8648,
              0x2e04090, RESUME, 0x2dda090, RESUME]),
}
ROLES = {
    "word": ["shrink_to", "insertion_sort", "FromIterator", "driftsort", "sdallocx", "Resume"],
    "addr": ["dedup_by", "FromIterator", "shrink_to", "insertion_sort", "driftsort",
             "VecDeque", "panic_in_cleanup", "vec..Vec", "Resume", "panic_in_cleanup"],
    "wide": ["dedup_by", "FromIterator", "shrink_to", "insertion_sort", "driftsort",
             "VecDeque", "Resume", "vec..Vec", "Resume"],
}


def functions(directory):
    items = {}
    for path in sorted(directory.glob("main.*.rcgu.o")):
        if not path.name.startswith(("main.main.", "main.librows.")):
            continue
        obj = u.Object(path.read_bytes())
        for f in h.functions([path], ""):
            items.setdefault(f.name, []).append((f, obj))
    return items


def inspect(root, image):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bodies, records, rejected = bytearray(), [], []

    def body(addr):
        return image.body(addr, image.frame(addr)["range"])

    def calls(addr, sites):
        rows = []
        for start, expected in sites.items():
            text = body(start)
            ins = list(md.disasm(text, start))
            if not (ins[-1].address + ins[-1].size == start + len(text)):
                raise AssertionError()
            found = [i.address for i in ins if i.mnemonic == "call" and i.op_str == hex(addr)]
            if not (found == expected):
                raise AssertionError()
            rows.append(dict(start=start, end=start+len(text), sha256=h.sha(text), calls=found))
        return rows

    for profile, (va, sites, targets) in CASES.items():
        items = functions(Path(root)/profile)
        (f, obj), = [pair for name in items if "9from_rows17" in name for pair in items[name]]
        edges = calls(va, sites)
        target = body(va)
        if not (len(f.body) == len(target)):
            raise AssertionError()
        helpers, names = [], []
        for x, role, addr in zip(f.fields, ROLES[profile], targets, strict=True):
            name = x["symbol"]
            if not name:
                if not (x["value"] == 0):
                    raise AssertionError()
                name, = [g.name for group in items.values() for g, o in group
                         if o is obj and g.index == x["section"]]
            if not (role in name):
                raise AssertionError((role, name))
            names.append(name)
            if addr in (FREE, PANIC, RESUME):
                continue
            # The two cleanup blocks are reversed in the rejected wide parent.
            if profile == "wide" and role in ("VecDeque", "vec..Vec"):
                addr = 0x2dda090 if role == "VecDeque" else 0x2e04090
            addr = SLOTS.get(addr, addr)
            dest = body(addr)
            info = dict(start=addr, length=len(dest), sha256=h.sha(dest), symbol=name)
            candidates = items.get(name, [])
            if candidates:
                helper, owner = candidates[0]
                if not (all(g.body == helper.body for g, _ in candidates)):
                    raise AssertionError()
                info.update(compiled_length=len(helper.body), compiled_sha256=h.sha(helper.body))
                if len(dest) == len(helper.body):
                    info.update(comparison=bp.compare(helper.body, dest, helper.relocations),
                                unwind=u.cause(owner.frame(helper.index, 0), image.frame(addr)))
            helpers.append(info)
        if profile == "wide":
            diff = bp.compare(f.body, target, f.relocations)
            if not (not diff["relocation_qualified"] and diff["non_relocation_difference_offsets"][0] == 234):
                raise AssertionError()
            frame = obj.frame(f.index, 0)
            if not (u.cause(frame, image.frame(va)) == "landing-pads"):
                raise AssertionError()
            rejected.append(dict(start=va, source=f.body.hex(), target=target.hex(), symbol=f.name,
                                 fields=f.relocations, names=names, target_edges=targets, callers=edges,
                                 helpers=helpers, comparison=diff, source_lsda=frame["lsda"].hex(),
                                 target_lsda=image.frame(va)["lsda"].hex()))
            (f, obj), = items[names[0]]
            va, sites, targets = 0x2318d90, {va: [0x2dafe8c]}, [FREE, FREE]
            target, edges, helpers = body(va), calls(va, sites), []
            names = [x["symbol"] for x in f.fields]
            if not (names == ["_rjem_sdallocx"] * 2):
                raise AssertionError()
        fields = [dict(r, symbol=name, destination=d)
                  for r, name, d in zip(f.relocations, names, targets, strict=True)]
        if not (all(x["addend"] == -4 and x["kind"] == (9 if x["destination"] in SLOTS else 4)
                   for x in fields)):
            raise AssertionError()

        def accept(code):
            return (len(code) == len(f.body) and bp.compare(f.body, code, fields)["relocation_qualified"]
                    and all(va + x["offset"] + 4 + struct.unpack_from("<i", code, x["offset"])[0]
                            == x["destination"] for x in fields))

        if not (accept(target) and not accept(target[:-1]) and not accept(target+b"\x00")):
            raise AssertionError()
        if not (not accept(image.body(va-1, len(target))) and not accept(image.body(va+1, len(target)))):
            raise AssertionError()
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            if not (not accept(bad)):
                raise AssertionError()
        frame, actual = obj.frame(f.index, 0), image.frame(va)
        if not (u.differences(frame, actual) == ([] if profile == "wide" else ["cfa"])):
            raise AssertionError()
        if not (frame["cfa"] == actual["cfa"] + (b"" if profile == "wide" else bytes(4))):
            raise AssertionError()
        if not (u.cause(dict(frame, range=len(target)-1), actual) == "range"):
            raise AssertionError()
        records.append(dict(start=va, end=va+len(target), profile=profile, symbol=f.name,
                            target_hex=target.hex(), target_body_sha256=h.sha(target),
                            source_body_sha256=h.sha(f.body), source_offset=len(bodies),
                            comparison=bp.compare(f.body, target, fields), relocations=fields,
                            callers=edges, helpers=helpers, fde=actual["fde"], cie=actual["cie"].hex(),
                            target_cfa=actual["cfa"].hex(), source_cfa=frame["cfa"].hex(),
                            lsda=(actual["lsda"] or b"").hex(), lsda_va=actual.get("lsda_va")))
        bodies.extend(f.body)
    return bytes(bodies), dict(target_sha256=h.SHA256, slots=SLOTS, records=records, rejected=rejected)


def register(doc):
    existing = load()["windows"]
    for i, r in enumerate(doc["records"]):
        a, b = r["start"], r["end"]
        key = f"node115-last-row-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < b and w["end"] > a:
                if not (w["id"] == key):
                    raise AssertionError()
        label = {"word": "L1Map last-value collector, u64 and f64 model",
                 "addr": "L1Map last-value collector, 20-byte key and 80-byte row",
                 "wide": "Vec::dedup_by on 128-byte TWAP rows"}[r["profile"]]
        window = dict(id=key, target="node115", component="foundation", start=a, end=b,
                      evidence=EV, source_kind="Rust 1.95.0 ThinLTO collector and deduplication",
                      label=f"{label} ({hex(a)})",
                      boundary_basis="Complete FDE and STT_FUNC, caller, destinations and unwind",
                      source=dict(path=SRC, encoding="binary", offset=r["source_offset"], length=b-a,
                                  body_sha256=r["source_body_sha256"]),
                      target_body_sha256=r["target_body_sha256"],
                      relocations=dict(path=EV, pointer=["records", i, "relocations"]))
        shard = "fp-foundation"
        if r["profile"] == "wide":
            window["dependency"] = "rust-alloc"
            shard = "dep-rust-alloc-02"
        upsert_windows([window], shard=f"research/byte-windows/{shard}.json",
                       evidence={p: h.sha(Path(p).read_bytes()) for p in (SRC, EV)})


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    if not (Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()):
        raise AssertionError()
    node = h.Node()
    if not (all(node.pointers[k] == v for k, v in SLOTS.items())):
        raise AssertionError()
    image = u.Image(node.data, u.TARGET_NAMES)
    data, doc = inspect(sys.argv[1], image)
    if not ((data, doc) == inspect(sys.argv[2], image)):
        raise AssertionError()
    print("Linux x86-64 #115", h.SHA256)
    for name, blob in [(SRC, data), (EV, (json.dumps(doc, indent=1)+"\n").encode())]:
        if "--write" in sys.argv:
            Path(name).write_bytes(blob)
        if not (Path(name).read_bytes() == blob):
            raise AssertionError()
        print(name, h.sha(blob))
    for r in doc["records"] + doc["rejected"]:
        c = r["comparison"]
        print(hex(r["start"]), c["bytes"], c["raw_equal_bytes"],
              c["equal_non_relocation_bytes"], c["relocation_qualified"])
        for x in r["helpers"]:
            print(" helper", hex(x["start"]), x.get("compiled_length"), x["length"],
                  x.get("comparison", {}).get("relocation_qualified"), x.get("unwind"))
    print("Two builds agree. Extent, shift, frame and bit controls passed.")
    if "--register" in sys.argv:
        register(doc)
