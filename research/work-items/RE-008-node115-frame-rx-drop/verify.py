"""RE-008 #3926. Rebuild <Rx<Frame> as Drop>::drop and its guard drop with the unchanged batch-17 sources and compare #115 0x5aab4c0 and 0x5a47d60."""
import importlib.util
import json
from pathlib import Path
import re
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
SLOTS = {0x64df4c0: 0x1680cab, 0x64e01e8: 0x5ce57c0, 0x64e01f8: 0x5bb59d0, 0x64e02e8: 0x5c9b050,
         0x64e4cb8: 0x5a8e7c0, 0x64e4f98: 0x5a8d7c0, 0x64e4fa0: 0x5a8b3e0}
PAYLOAD = {}
ROLES = {
    "209drop_in_place$LT$$LT$tokio..sync..mpsc..chan..Rx": [0x5a47d60],
    "Rx$LT$T$GT$3pop": [0x581a100],
    "Arc$LT$T$C$A$GT$9drop_slow": [0x64e4f98, 0x64e4fa0, 0x64e4cb8],
    "notify_waiters": [0x64e01e8],
    "lock_slow": [0x64e01f8],
    "process5abort": [0x64e02e8],
    "_Unwind_Resume": [0x63f0a50],
    "panic_in_cleanup": [0x64df4c0],
}
FUNCTIONS = {
    ("<Rx<Frame> as Drop>::drop", "ends", r"chan\.\.Rx\$LT\$T\$C\$S\$GT\$\$u20\$as\$u20\$core\.\.ops\.\.drop\.\.Drop\$GT\$4drop17h", 628): {0x5aab4c0: [0x64e01e8, 0x581a100, 0x64e4f98, 0x64e4fa0, 0x64e4cb8, 0x581a100, 0x581a100, 0x64e4f98, 0x64e4fa0, 0x64e4cb8, 0x64e02e8, 0x64e01f8, 0x64e4fa0, 0x63f0a50, 0x64e4fa0, 0x5a47d60, 0x63f0a50, 0x64df4c0]},
    ("drop the Rx<Frame> drop guard", "ends", r"209drop_in_place\$LT\$\$LT\$tokio\.\.sync\.\.mpsc\.\.chan\.\.Rx", 219): {0x5a47d60: [0x581a100, 0x64e4fa0, 0x581a100, 0x64e4f98, 0x64e4cb8, 0x64e02e8, 0x64e4fa0, 0x63f0a50]},
}
USERS = {0x5aab4c0: [0x5a3a150], 0x5a47d60: [0x5aab4c0]}


def users(target):
    """Direct callers of each function in #115."""
    for start, callers in USERS.items():
        for user in callers:
            check(start in drops.uses(target, user), ("user", hex(start), hex(user)))
    return {hex(s): [hex(u) for u in us] for s, us in sorted(USERS.items())}


def unhashed(text):
    """Batch 15 drops the hash that ends a legacy symbol, but not when ThinLTO promotion appends .llvm.<number>. Both
    numbers follow the checkout and toolchain, not the source, so they are not compared; the name before them is."""
    return re.sub(r'17h[0-9a-f]{16}E\.llvm\.\d+"', '"', text)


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
                  direct_callers=users(target), records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check(unhashed((HERE / name).read_text()) == unhashed(text+"\n"), name)
    for r in records:
        print(hex(r["start"]), r["role"], r["end"]-r["start"], "bytes,", r["comparison"]["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 consensus Frame receiver drop, {len(records)} FDEs, {total} bytes,",
          f"{total} corruption controls, two builds")


if __name__ == "__main__":
    main()
