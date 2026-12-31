"""RE-008. Rebuild the drop of one 0xb0-byte consensus row, (u64, Value), and compare two whole #115 FDEs."""
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "batch_15", HERE.parent / "RE-008-node115-consensus-identity-batch-15/verify.py")
b15 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b15)
from verify import Target, SHA, check, sha

PLT32, GOTPCREL = 4, 9
UNITS = 4
b15.HERE = HERE
b15.CHANNELS = {"rows": [a.replace("-units=1", f"-units={UNITS}").replace("=senders", "=rows")
                         for a in b15.CHANNELS["senders"]]}
PATTERN = r"drop_in_place\$LT\$\$LP\$u64\$C\$channels\.\.Value\$RP\$\$GT\$17h"
CLOSE, CHAN, COUNTER = "list11Tx$LT$T$GT$5close", "Arc$LT$T$C$A$GT$9drop_slow", "Arc$LT$T$C$A$GT$9drop_slow"
SENDER = "drop_in_place$LT$messages..Counted$LT$tokio..sync..mpsc..unbounded..UnboundedSender$LT$alloc..sync..Arc$LT$alloc..vec..Vec$LT$u8$GT$$GT$$GT$$GT$$GT$"
HV, PANIC, RESUME = "channels..hvm..Hv$u20$as$u20$core..ops..drop..Drop$GT$4drop", "panic_in_cleanup", "_Unwind_Resume"
ROLES = [(CLOSE, PLT32), (CHAN, GOTPCREL), (COUNTER, GOTPCREL), (SENDER, PLT32), (HV, PLT32),
         (CHAN, GOTPCREL), (COUNTER, GOTPCREL), (SENDER, PLT32), (PANIC, GOTPCREL), (PANIC, GOTPCREL),
         (PANIC, GOTPCREL), (HV, PLT32), (RESUME, PLT32), (PANIC, GOTPCREL)]
SLOTS = {0x64e4cb0: 0x5a8b950, 0x64e4ca8: 0x5a8c0f0, 0x64df4c0: 0x1680cab}
COPIES = {
    0x5b22940: dict(sender=0x5b0a910, hv=0x5b29300, callers=[0x4f35a30, 0x5b273d0]),
    0x57e35b0: dict(sender=0x57d6fe0, hv=0x57e5c90, callers=[0x57dba60, 0x585fa30]),
}
SIZE = 311


def edges(copy):
    d = {CLOSE: 0x581b8c0, SENDER: copy["sender"], HV: copy["hv"], PANIC: 0x64df4c0, RESUME: 0x63f0a50}
    chan = iter([0x64e4cb0, 0x64e4ca8, 0x64e4cb0, 0x64e4ca8])
    return [(want, kind, next(chan) if want == CHAN else d[want]) for want, kind in ROLES]


def rebuild(target):
    objects = [b15.Object(data) for data in b15.build()["rows"]]
    records, code = [], b""
    for start, copy in COPIES.items():
        record, body = b15.analyze(target, objects, "drop (u64, Value) row", PATTERN, start, SIZE, edges(copy))
        if not code:
            code = body
        check(body == code, "one compiled body")
        records.append(record | {"source_offset": 0, "build": "rows"})
    return records, code


def main():
    (b15.ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    calls = {}
    for start, copy in COPIES.items():
        sites = []
        for user in copy["callers"]:
            body = target.body(user)
            for at in range(len(body) - 4):
                if body[at] == 0xe8 and user + at + 5 + int.from_bytes(body[at+1:at+5], "little", signed=True) == start:
                    sites.append(hex(user + at))
        check(sites, ("caller", hex(start)))
        calls[hex(start)] = sites
    result = dict(target_sha256=SHA, vendor=b15.VENDOR, manifest=b15.MANIFEST,
                  builds=dict(messages=b15.MESSAGES, **b15.CHANNELS),
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  got={hex(s): hex(d) for s, d in SLOTS.items()}, call_sites=calls, records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text + "\n")
        check((HERE / name).read_text() == text + "\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], r["end"] - r["start"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"] - r["start"] for r in records)
    print(f"PASS #115 consensus row drop, {len(records)} FDEs, {total} bytes, {total} corruption controls, two builds")


if __name__ == "__main__":
    main()
