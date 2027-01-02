"""RE-001 #3906. Compare owning iterator cleanup and both typed destinations."""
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
sys.path.insert(0, str(P.parent / "RE-009-node115-abci-config-readers"))
import harness as h
import byte_progress as bp
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

# Root, selected callers, stride, tree and slice releases.
CASES = [
    (0x4ded240, (0x4d52b60,), 88, 0x5255190, 0x57d8de0),
    (0x562dd40, (0x5601e50, 0x5605ee0), 56, 0x5254400, 0x57dcb00),
]
SRC, EV = str(P / "bodies.bin"), str(P / "comparison.json")


def targets(start, raw, fields):
    return [start + r["offset"] + 4 + struct.unpack_from("<i", raw, r["offset"])[0]
            for r in fields]


def check(directory, image):
    funcs = {}
    for path in sorted((Path(directory) / "5").glob("it81.it81.*.rcgu.o")):
        obj = unwind.Object(path.read_bytes())
        for f in h.functions([path], ""):
            assert f.name not in funcs
            funcs[f.name] = f, obj
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bodies = bytearray()
    offsets = {}
    records = []
    for va, callers, size, tree, rows in CASES:
        frame = image.frame(va)
        assert frame["range"] == 230
        raw = image.body(va, 230)
        xrefs = []
        for caller in callers:
            end = caller + image.frame(caller)["range"]
            calls = [i.address for i in cs.disasm(image.body(caller, end-caller), caller)
                     if i.mnemonic == "call" and i.op_str == hex(va)]
            assert calls
            xrefs.append(dict(start=caller, end=end, calls=calls))
        (root, obj), = [(f, o) for name, (f, o) in funcs.items()
                        if "6Owning" in name and ("5L1Map" in name) == (size == 56)]
        assert len(root.body) == len(raw)
        controls = []
        for label, length in [(".", 218), ("4", 232)]:
            control, = [g for path in (Path(directory) / label).glob("it81.it81.*.rcgu.o")
                        for g in h.functions([path], "6Owning") if g.name == root.name]
            assert len(control.body) == length
            controls.append(dict(profile=label, length=length, sha256=h.sha(control.body)))
        loads = [i.address for i in cs.disasm(raw, 0)
                 if i.mnemonic == "mov" and i.op_str == "rax, qword ptr [rbx + 8]"]
        assert len(loads) == 2
        if size not in offsets:
            offsets[size] = len(bodies)
            bodies.extend(root.body)
        pos = offsets[size]
        assert bodies[pos:pos+230] == root.body
        fields = [dict(r, symbol=x["symbol"]) for r, x in zip(root.relocations, root.fields, strict=True)]
        assert [r["kind"] for r in fields] == [4, 4, 4, 9, 4, 9, 4, 9]
        assert _strict_all(r["addend"] == -4 for r in fields)
        names = [r["symbol"] for r in fields]
        assert "8IntoIter" in names[0] and "4Drop4drop" in names[0]
        assert "drop_in_placeST" in names[1] and names[1] == names[2] == names[4]
        assert names[3] == names[5] == "_rjem_sdallocx"
        assert names[6] == "_Unwind_Resume" and "panic_in_cleanup" in names[7]
        expected = [tree, rows, rows, 0x64df4a0, rows, 0x64df4a0, 0x63f0a50, 0x64df4c0]
        for r, dest in zip(fields, expected, strict=True):
            r["destination"] = dest

        def accepts(code):
            return (len(code) == 230 and bp.compare(root.body, code, root.relocations)["relocation_qualified"]
                    and targets(va, code, fields) == expected)

        assert accepts(raw) and not accepts(raw[:-1])
        for i in range(230):
            bad = bytearray(raw)
            bad[i] ^= 1
            assert not accepts(bad)
        compiled = obj.frame(root.index, 0)
        assert unwind.cause(compiled, frame) == "equal"
        assert unwind.cause(dict(compiled, range=229), frame) == "range"
        helpers = []
        for addr, name in zip((tree, rows), names[:2], strict=True):
            f, obj = funcs[name]
            target = image.frame(addr)
            code = image.body(addr, target["range"])
            cause = unwind.cause(obj.frame(f.index, 0), target)
            comparison = None
            if len(code) == len(f.body):
                comparison = bp.compare(f.body, code, f.relocations)
                assert comparison["relocation_qualified"] and cause == "equal"
            helpers.append(dict(start=addr, end=addr+len(code), symbol=name, length=len(f.body),
                                source_sha256=h.sha(f.body), target_sha256=h.sha(code), unwind=cause,
                                comparison=comparison, fields=f.relocations,
                                destinations=targets(addr, code, f.relocations) if comparison else None))
        assert _strict_all(r["comparison"] for r in helpers)
        records.append(dict(start=va, end=va+230, xrefs=xrefs,
                            row_size=size, symbol=root.name, source_offset=pos,
                            source_body_sha256=h.sha(root.body), target_body_sha256=h.sha(raw),
                            target_hex=raw.hex(), relocations=fields, fde=frame["fde"],
                            cie=frame["cie"].hex(), cfa=frame["cfa"].hex(),
                            lsda_va=frame["lsda_va"], lsda=frame["lsda"].hex(),
                            comparison=bp.compare(root.body, raw, root.relocations),
                            helpers=helpers, loads=loads, controls=controls))
    return bytes(bodies), records


def register(records):
    windows = []
    existing = load()["windows"]
    for i, r in enumerate(records):
        start, end = r["start"], r["end"]
        key = f"node115-iter-reload-{start:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < end and w["end"] > start:
                assert w["id"] == key
        windows.append(dict(
            id=key, component="foundation", dependency="rust-core", target="node115",
            start=start, end=end, evidence=EV,
            label=f"core::ptr::drop_in_place of owning L1Map iterator, {r['row_size']} B row model ({hex(start)})",
            boundary_basis="Complete FDE and STT_FUNC, direct caller, both typed helpers and unwind",
            source_kind="Rust 1.95.0 ThinLTO iterator drop",
            source=dict(path=SRC, offset=r["source_offset"], length=end-start, encoding="binary",
                        body_sha256=r["source_body_sha256"]),
            target_body_sha256=r["target_body_sha256"],
            relocations=dict(path=EV, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/dep-rust-core-02.json",
                   evidence={p: h.sha(Path(p).read_bytes()) for p in (SRC, EV)})


if __name__ == "__main__":
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])
    assert Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    node = h.Node()
    image = unwind.Image(node.data, unwind.TARGET_NAMES)
    slots = {hex(k): node.pointers[k] for k in (0x64df4a0, 0x64df4c0)}
    assert list(slots.values()) == [0x635de30, 0x1680cab]
    body, results = check(sys.argv[1], image)
    assert (body, results) == check(sys.argv[2], image)
    doc = dict(target_sha256=h.SHA256, slots=slots, records=results)
    print("Linux x86-64 node #115", h.SHA256)
    for name, data in [(SRC, body), (EV, (json.dumps(doc, indent=1)+"\n").encode())]:
        if "--write" in sys.argv:
            Path(name).write_bytes(data)
        assert Path(name).read_bytes() == data
        print(name, h.sha(data))
    for r in results:
        c = r["comparison"]
        print(hex(r["start"]), r["row_size"], "raw", c["raw_equal_bytes"], "stable",
              c["equal_non_relocation_bytes"], "helpers",
              [a["length"] for a in r["helpers"]], "capacity reloads", r["loads"])
    print("Two builds agree. Default and four-block controls miss. Short bodies, short frames and every byte mutation rejected.")
    if "--register" in sys.argv:
        register(results)
