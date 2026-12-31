"""RE-008 #3926. Rebuild the drop of a boxed outbound message and compare whole #115 FDEs."""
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
# Build: codegen units of the message crate.
BUILDS = {"eight": ([a.replace("-units=3", "-units=8") for a in ends.MESSAGES],
                    [a.replace("=senders", "=eight") for a in ends.CHANNELS["senders"]])}
# GOT slot: function named by its relative relocation.
SLOTS = {0x64df4a0: 0x635de30, 0x64e4cb8: 0x5a8e7c0}
TABLES = {0x2e00890: (0x61603c, 6)}
TABLE = ".rodata._ZN4core3ptr64drop_in_place$LT$alloc..boxed..Box$LT$messages..Outbound$GT$$GT$"
# Symbol name in the rebuilt object: the only #115 addresses it may stand for.
ROLES = {
    "10dying_next": [0x2448aa0],
    "drop_in_place$LT$messages..Parent$GT$": [0x2dfc290],
    "drop_in_place$LT$messages..Tc$GT$": [0x2df8f70],
    "drop_in_place$LT$messages..Status$GT$": [0x2dfc880],
    "_Unwind_Resume": [0x63f0a50],
    "_rjem_sdallocx": [0x64df4a0],
    "Arc$LT$T$C$A$GT$9drop_slow": [0x64e4cb8],
}
FUNCTIONS = {
    ("drop Box<Outbound>", "eight",
     r"drop_in_place\$LT\$alloc\.\.boxed\.\.Box\$LT\$messages\.\.Outbound\$GT\$\$GT\$17h",
     361): {
        0x2e00890: [0x61603c, 0x64e4cb8, 0x64df4a0, 0x2dfc290, 0x2df8f70, 0x2dfc880, 0x64df4a0, 0x2448aa0, 0x64df4a0,
            0x64df4a0, 0x63f0a50],
    },
}
# One call path from each function up to a function of the consensus closure packet.
PATHS = {0x2e00890: [0x2e098e0]}


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target, edges = Target(), tasks.edges
    # Batch 17 names the jump table of its own enum; this packet has another one.
    tasks.edges = lambda t: {start: [(TABLE, *rest) if name.startswith(".rodata.") else (name, *rest)
                                     for name, *rest in rows] for start, rows in edges(t).items()}
    tasks.HERE, tasks.BUILDS, tasks.SLOTS = HERE, BUILDS, SLOTS
    tasks.ROLES, tasks.FUNCTIONS, tasks.TABLES, drops.PATHS = ROLES, FUNCTIONS, TABLES, PATHS
    records, code, jumps = tasks.rebuild(target)
    check((records, code, jumps) == tasks.rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, vendor=ends.VENDOR, manifest=ends.MANIFEST, builds=BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  got={hex(s): hex(d) for s, d in sorted(SLOTS.items())}, jump_tables=jumps,
                  call_paths=drops.paths(target, [r["start"] for r in records]), records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    for r in records:
        print(hex(r["start"]), r["role"], r["end"]-r["start"], "bytes,", r["comparison"]["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 consensus boxed outbound drop, {len(records)} FDEs, {total} bytes,",
          f"{total} corruption controls, two builds")


if __name__ == "__main__":
    main()
