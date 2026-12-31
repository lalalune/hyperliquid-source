"""RE-008 #3926. Rebuild Arc<Chan<Numbered<Bytes>>>::drop_slow with the unchanged batch-17 sources and compare #115 0x5a8b950."""
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "task_channels", HERE.parent / "RE-008-node115-consensus-identity-batch-17/verify.py")
tasks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tasks)
from verify import Target, SHA, ROOT, check, sha

ends, drops = tasks.ends, tasks.drops
SOURCE = HERE.parent / "RE-008-node115-consensus-identity-batch-17"
BUILDS = {"ends": tasks.BUILDS["ends"]}
SLOTS = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e4cb8: 0x5a8e7c0}
PAYLOAD = {0x5a8b950: 24}
ROLES = {
    "Arc$LT$T$C$A$GT$9drop_slow": [0x64e4cb8],
    "Rx$LT$T$GT$3pop": [0x5819b20],
    "_rjem_sdallocx": [0x64df4a0],
    "_Unwind_Resume": [0x63f0a50],
    "panic_in_cleanup": [0x64df4c0],
}
FUNCTIONS = {
    ("Arc<Chan<Numbered<Bytes>>>::drop_slow", "ends", r"Arc\$LT\$T\$C\$A\$GT\$9drop_slow17h", 328): {
        0x5a8b950: [0x64e4cb8, 0x5819b20, 0x64e4cb8, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50, 0x64df4c0],
    },
}
GOT = 0x64e4cb0
USERS = [0x2dde540, 0x2dde4b0, 0x2a95480, 0x24b4d50, 0x2781e60, 0x230eae0]


def users(target):
    """Functions that reach 0x5a8b950 through its GOT slot, and the slot itself."""
    check(target.relative[GOT] == 0x5a8b950, "GOT slot")
    for user in USERS:
        check(0x5a8b950 in drops.uses(target, user), ("user", hex(user)))
    return [hex(u) for u in USERS]


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    tasks.HERE, tasks.BUILDS, tasks.SLOTS, tasks.PAYLOAD = SOURCE, BUILDS, SLOTS, PAYLOAD
    tasks.ROLES, tasks.FUNCTIONS, tasks.TABLES = ROLES, FUNCTIONS, {}
    sizes = tasks.blocks(target)
    records, code, _ = tasks.rebuild(target)
    check((records, code, {}) == tasks.rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, vendor=ends.VENDOR, manifest=ends.MANIFEST, builds=BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((SOURCE / "source").iterdir())},
                  got={hex(s): hex(d) for s, d in sorted(SLOTS.items())}, block_bytes=sizes,
                  got_users=users(target), records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    for r in records:
        print(hex(r["start"]), r["role"], r["end"]-r["start"], "bytes,", r["comparison"]["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 consensus channel drop_slow, {len(records)} FDEs, {total} bytes,",
          f"{total} corruption controls, two builds")


if __name__ == "__main__":
    main()
