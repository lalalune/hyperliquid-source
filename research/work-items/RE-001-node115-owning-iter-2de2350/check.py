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
from vaults_registry_i3925 import load

# Root, caller, row stride, tree Drop::drop, row slice. Last row is a control.
CASES = [
    (0x29e94b0, 0x29a6b90, 56, 0x24812e0, 0x24af750),
    (0x2de2350, 0x2cf8f20, 88, 0x2483990, 0x24abca0),
    (0x3cf6660, 0x3bca9b0, 88, 0x3938810, 0x452d3a0),
    (0x4355680, 0x4344040, 56, 0x39403e0, 0x4530ce0),
    (0x3cf7320, 0x3bf6950, 56, 0x393bf20, 0x452d8d0),
]
SRC, EV = str(P / "bodies.bin"), str(P / "comparison.json")


def targets(start, raw, fields):
    return [start + r["offset"] + 4 + struct.unpack_from("<i", raw, r["offset"])[0]
            for r in fields]


def check(directory, image):
    funcs = {}
    for path in sorted(Path(directory).glob("it81.it81.*.rcgu.o")):
        obj = unwind.Object(path.read_bytes())
        for f in h.functions([path], ""):
            assert f.name not in funcs
            funcs[f.name] = f, obj
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bodies = bytearray()
    offsets = {}
    records = []
    for va, caller, size, tree, rows in CASES:
        frame = image.frame(va)
        assert frame["range"] == 218
        raw = image.body(va, 218)
        end = caller + image.frame(caller)["range"]
        calls = [i.address for i in cs.disasm(image.body(caller, end-caller), caller)
                 if i.mnemonic == "call" and i.op_str == hex(va)]
        assert calls
        (root, obj), = [(f, o) for name, (f, o) in funcs.items()
                        if "6Owning" in name and ("5L1Map" in name) == (size == 56)]
        assert len(root.body) == len(raw)
        if size not in offsets:
            offsets[size] = len(bodies)
            bodies.extend(root.body)
        pos = offsets[size]
        assert bodies[pos:pos+218] == root.body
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
            return (len(code) == 218 and bp.compare(root.body, code, root.relocations)["relocation_qualified"]
                    and targets(va, code, fields) == expected)

        assert accepts(raw) and not accepts(raw[:-1])
        for i in range(218):
            bad = bytearray(raw)
            bad[i] ^= 1
            assert not accepts(bad)
        compiled = obj.frame(root.index, 0)
        assert unwind.cause(compiled, frame) == "equal"
        assert unwind.cause(dict(compiled, range=217), frame) == "range"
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
        qualified = all(r["comparison"] for r in helpers)
        assert qualified == (va != 0x3cf7320)
        if not qualified:
            assert [r["unwind"] for r in helpers] == ["range", "range"]
        records.append(dict(start=va, end=va+218, caller=caller, caller_end=end, calls=calls,
                            row_size=size, symbol=root.name, source_offset=pos,
                            source_body_sha256=h.sha(root.body), target_body_sha256=h.sha(raw),
                            target_hex=raw.hex(), relocations=fields, fde=frame["fde"],
                            cie=frame["cie"].hex(), cfa=frame["cfa"].hex(),
                            lsda_va=frame["lsda_va"], lsda=frame["lsda"].hex(),
                            comparison=bp.compare(root.body, raw, root.relocations),
                            helpers=helpers, accepted=qualified))
    return bytes(bodies), records


def check_prior(records):
    existing = load()["windows"]
    for r in records:
        if not r["accepted"]:
            continue
        prior, = [w for w in existing if w["target"] == "node115" and w["start"] == r["start"]]
        assert prior["end"] == r["end"]
        assert prior["target_body_sha256"] == r["target_body_sha256"]
        assert prior["source"]["body_sha256"] == r["source_body_sha256"]


if __name__ == "__main__":
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--check-prior"])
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
              [(a["length"], a["end"]-a["start"]) for a in r["helpers"]],
              "accepted" if r["accepted"] else "excluded")
    print("Two builds agree. Short bodies, short frames and every byte mutation rejected.")
    if "--check-prior" in sys.argv:
        check_prior(results)
