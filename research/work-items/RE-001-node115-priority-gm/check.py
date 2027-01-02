"""RE-001 #3929, #115 PriorityRateTracker.gpc.gm pretty JSON placements."""
import csv
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
sys.path.insert(0, str(ITEMS/"RE-009-node115-abci-config-readers"))
import harness as h
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

# parent, key pair, map entry, reserve, begin_object location, decimal formatter
ROWS = {
    0x2baef20: (0x2baeb50, 0x60d26e, 0x2590810, 0x231e050, 0x644f200, 0x25fba40),
    0x3bf0420: (0x3bf00b0, 0x7bae4a, 0x4648c20, 0x43bd910, 0x64787e0, 0x46ef580),
}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def extract(root):
    objects = sorted((root/"target/release/deps").glob("app-*.sig-*.rcgu.o"))
    fn, = h.functions(objects, "GossipPriorityParams")
    if not ("9serialize" in fn.name and len(fn.body) == 518):
        raise AssertionError()
    frames = []
    for path in objects:
        obj = unwind.Object(path.read_bytes())
        for names, section, offset, size in obj.functions():
            if fn.name in names:
                frames.append(obj.frame(section, offset))
    frame, = frames
    helper, = h.functions(objects, fn.fields[1]["symbol"])
    return fn, frame, helper


def inspect(node, image, root):
    fn, frame, helper = extract(root)
    hits = [r["start"] for r in h.census(node, fn)]
    if not (hits == [*ROWS, 0x547b120]):
        raise AssertionError()
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        scope = {r[0]: r[1:] for r in csv.reader(src, delimiter="\t") if not r[-1]}
    records = []
    for a, (parent, keys, entry, reserve, loc, decimal) in ROWS.items():
        raw = node.read(a, 518)
        target = image.frame(a)
        if not (scope[hex(a)][:3] == [hex(a+518), "518", ""]):
            raise AssertionError()
        if not (target["range"] == 518 and target["lsda"] is None):
            raise AssertionError()
        if not (unwind.cause(frame, target) == "equal"):
            raise AssertionError()
        if not (unwind.cause(dict(frame, range=517), target) == "range"):
            raise AssertionError()
        r = h.match(node, a, fn)
        if not (r["consistent"] and r["bindings"][0]["literal"] == b"gm".hex()):
            raise AssertionError()
        if not (node.read(keys, 6) == b"gpagpc"):
            raise AssertionError()
        caller = node.read(parent, image.frame(parent)["range"])
        ops = {i.address-parent: i for i in CS.disasm(caller, parent)}
        for offset, key in ((0x58, keys), (0x7f, keys+3)):
            op = ops[offset]
            if not (op.mnemonic == "lea" and op.address+op.size+op.disp == key):
                raise AssertionError()
            if not (ops[offset+10].op_str == "edx, 3"):
                raise AssertionError()
        if not (ops[0x9d].op_str == "rdi, [rbx + 0xa0]"):
            raise AssertionError()
        if not (ops[0xd5].mnemonic == "call" and ops[0xd5].op_str == hex(a)):
            raise AssertionError()
        if not (image.frame(entry)["range"] == 258):
            raise AssertionError()
        nested = node.read(entry, 258)
        if not (nested[0x1c:0x1f] == bytes.fromhex("488b3b")):
            raise AssertionError()
        call, = CS.disasm(nested[0x50:0x55], entry+0x50)
        if not (call.mnemonic == "call" and call.op_str == hex(decimal)):
            raise AssertionError()
        if not (image.frame(decimal)["range"] == 322 and len(helper.body) != 258):
            raise AssertionError()
        r.update(source_offset=0, parent=parent, parent_size=len(caller), caller_hex=caller[0x58:0xda].hex(),
                 call_site=parent+0xd5, keys=keys, entry_hex=nested[:0x55].hex(),
                 decimal=decimal, target_hex=raw.hex(), fde=target["fde"],
                 cfa=frame["cfa"].hex(), cie=frame["cie"].hex())
        gm = 0x60d24e if a == 0x2baef20 else 0x7bae2d
        refs = [gm, entry, 0x64df508, *([reserve]*4), loc, 0x64df520, loc-24, 0x64df848]
        placed = bytearray(fn.body)
        mask = set()
        for rel, b, dest in zip(fn.fields, r["bindings"], refs, strict=True):
            pos = rel["offset"]
            if not (rel["addend"] == -4 and placed[pos:pos+4] == bytes(4)):
                raise AssertionError()
            if not (int(b.get("slot", b["node"]), 16) == dest):
                raise AssertionError()
            placed[pos:pos+4] = struct.pack("<i", dest-a-pos-4)
            mask.update(range(pos, pos+4))
        if not (placed == raw and len(mask) == 44):
            raise AssertionError()
        if not (r["bindings"][2]["node"] == "memcpy"):
            raise AssertionError()
        for slot, expected in [(0x64df520, 0x1681da0), (0x64df848, 0x1681e40)]:
            if not (node.pointers[slot] == expected):
                raise AssertionError()
        r["locations"] = []
        for va, line in [(loc, 2022), (loc-24, 2032)]:
            _, n, l, col = struct.unpack("<QQII", node.read(va, 24))
            path = node.pointers[va]
            if not ((l, col) == (line, 9) and node.read(path, n).endswith(b"serde_json/src/ser.rs")):
                raise AssertionError()
            r["locations"].append(dict(address=va, path_va=path, length=n, line=l, column=col))
        for i in range(518):
            bad = bytearray(raw)
            bad[i] ^= 1
            if not (h.byte_progress.compare(fn.body, bad, fn.relocations)["relocation_qualified"] == (i in mask)):
                raise AssertionError()
            if not (bad != placed):
                raise AssertionError()
        records.append(r)
    return fn.body, dict(target_sha256=h.SHA256, records=records, census=hits,
                         probe_entry_size=len(helper.body), probe_entry_sha256=h.sha(helper.body))


def register(doc, files):
    if not (HERE.parent == ITEMS):
        raise AssertionError()
    src, ev = map(str, files)
    existing = load()["windows"]
    windows = []
    for i, r in enumerate(doc["records"]):
        a = r["start"]
        key = f"node115-gossip-priority-gm-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                if not (w["id"] == key):
                    raise AssertionError()
        label = "PriorityRateTracker gpc pretty JSON writer of gm"
        if i:
            label += " [same compiled body as 0x2baef20, different bindings]"
        windows.append(dict(id=key, component="orderbook", target="node115",
                            start=a, end=r["end"], evidence=ev, label=label,
                            boundary_basis="Complete FDE, tracker caller, STT_FUNC and matching unwind",
                            source_kind="Rust 1.95.0 ThinLTO derived Serialize",
                            source=dict(path=src, offset=0, length=518, encoding="binary",
                                        body_sha256=r["source_body_sha256"]),
                            target_body_sha256=r["target_body_sha256"],
                            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/fp-orderbook.json",
                   evidence={str(p): h.sha(b) for p, b in files.items()})


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    node = h.Node()
    image = unwind.Image(node.data, unwind.TARGET_NAMES)
    left, right = map(Path, sys.argv[1:3])
    if not (left.resolve() != right.resolve()):
        raise AssertionError()
    blob, doc = inspect(node, image, left)
    if not ((blob, doc) == inspect(node, image, right)):
        raise AssertionError()
    files = {HERE/"bodies.bin": blob, HERE/"comparison.json": h.dump(doc)}
    for path, data in files.items():
        if sys.argv[3:] == ["--write"]:
            path.write_bytes(data)
        if not (path.read_bytes() == data):
            raise AssertionError()
        print(h.sha(data), path.name)
    print("Linux x86-64 #115", h.SHA256)
    for r in doc["records"]:
        print(hex(r["start"]), hex(r["end"]), r["comparison"])
    print("Both builds agree. All byte mutations and shorter frames rejected.")
    print("serialize_entry", doc["probe_entry_size"], "vs 258, no helper credit")
    if sys.argv[3:] == ["--register"]:
        register(doc, files)
