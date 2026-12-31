"""RE-008 #3926. Rebuild the override watcher and the peer sender, and compare whole #115 FDEs."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "spawner", HERE.parent / "RE-008-node115-consensus-identity-batch-19/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
from verify import Target, SHA, ROOT, check, sha

PC32, PLT32, GOTPCREL, COPY, RESUME, CLEANUP, data = (
    base.PC32, base.PLT32, base.GOTPCREL, base.COPY, base.RESUME, base.CLEANUP, base.data)
FLAGS = [a for a in base.FLAGS if not a.startswith("--edition")]+["-Clto=thin"]
UPSTREAM = ["-Ccodegen-units=1", "--crate-type=rlib"]
NODE = ["--crate-type=bin", "--crate-name=node", "-Csave-temps"]
IGNORE = "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"
base.HERE = HERE
base.BUILDS = {
    "watch": [FLAGS+UPSTREAM+["--edition=2024", "--crate-name=settings", "--out-dir=watch", "settings.rs"],
              FLAGS+NODE+["--edition=2024", "-Ccodegen-units=6", "--extern=settings=watch/libsettings.rlib",
                          "--out-dir=watch", "watch.rs"]],
    "send": [FLAGS+UPSTREAM+["--edition=2021", "--crate-name=messages", "--out-dir=send", "messages.rs"],
             FLAGS+NODE+["--edition=2021", "-Ccodegen-units=4", "--extern=messages=send/libmessages.rlib", IGNORE,
                         "--out-dir=send", "node.rs"]],
}
SERVER = "node/src/consensus/server.rs"
MALLOC, SDALLOCX, ALLOC_ERROR, ABORT, FORMAT, KIND = 0x64df480, 0x64df4a0, 0x64df490, 0x64e02e8, 0x64df6e8, 0x64ebcd0
base.SLOTS = {MALLOC: 0x6355830, SDALLOCX: 0x635de30, ALLOC_ERROR: 0x141e251, 0x64df4c0: 0x1680cab,
              FORMAT: 0x141e3a0, ABORT: 0x5c9b050, KIND: 0x581fd50, 0x64e1360: 0x1681e80, 0x64dfdc8: 0x5ce8da0,
              0x64dfdb8: 0x5ce86d0, 0x64e7250: 0x5a8cdb0}
base.LOCATIONS = {0x64b8e38: (SERVER, 732, 58), 0x64b8e50: (SERVER, 737, 26), 0x64b8ee8: (SERVER, 459, 35)}
# Read-only data behind the remaining operands.
DATA = {0x458800: struct.pack("<4d", 0.6, 0.0, 0.001, 0.6), 0x93b694: b"consensus_override_fraction",
        0x93b707: b"send_to_destination", 0x449fbe: b"\x0fconsensus send \xc0\x00"}

ABORTS = ("7process5abort", GOTPCREL, ABORT)
FREE = ("_rjem_sdallocx", GOTPCREL, SDALLOCX)
TIMER = ("drop_in_place$LT$core..option..Option$LT$tokio..runtime..Timer$GT$$GT$", PLT32, 0x5a52490)
MESSAGE = ("drop_in_place$LT$messages..Message$GT$", PLT32, 0x5a4bfb0)


def drop_slow(slot):
    return "Arc$LT$T$C$A$GT$9drop_slow", GOTPCREL, slot


base.FUNCTIONS = [
    ("watch", "watch consensus_override_fraction", r"4node5watch28_", 0x5a794a0, 642, [
        data(0x64b8e38), ("panic_const_async_fn_resumed_panic", GOTPCREL, 0x64e1360),
        ("drop_in_place$LT$node..delay..sleep_seconds..", PLT32, 0x5a52790),
        ("5delay13sleep_seconds28_", PLT32, 0x5a2f550), drop_slow(0x64dfdc8), drop_slow(0x64dfdb8), TIMER,
        data(0x93b694), data(0x64b8e50), ("4Lock5scope", PLT32, 0x4f22d90), ("switch.table.", PC32, 0x458800),
        ("list11Tx$LT$T$GT$4push", PLT32, 0x581a6e0), ABORTS, TIMER, CLEANUP, drop_slow(0x64e7250),
        ("drop_in_place$LT$node..Counted$GT$", PLT32, 0x5a50500), RESUME, CLEANUP]),
    ("send", "send a message to one peer", r"4node4Node4send17h", 0x5a7c4d0, 765, [
        ("Kind$u20$as$u20$core..fmt..Display$GT$3fmt", GOTPCREL, KIND), data(0x449fbe),
        ("6format12format_inner", GOTPCREL, FORMAT), COPY, data(0x93b707), data(0x64b8ee8),
        ("7network4Lock5scope", PLT32, 0x4f1f550), MESSAGE, ("_rjem_malloc", GOTPCREL, MALLOC), COPY,
        ("list11Tx$LT$T$GT$4push", PLT32, 0x581b6b0), ("drop_in_place$LT$messages..Task$GT$", PLT32, 0x5a4c620),
        FREE, ABORTS, ("18handle_alloc_error", GOTPCREL, ALLOC_ERROR), MESSAGE, MESSAGE, CLEANUP, MESSAGE, FREE,
        RESUME, CLEANUP]),
]


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = base.facts(target)
    for va, value in DATA.items():
        check(target.read(".rodata", va, len(value)) == value, f"data {va:#x}")
    records, code = base.rebuild(target)
    check((records, code) == base.rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, vendors=base.VENDORS, manifest=base.MANIFEST, builds=base.BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, data={hex(k): v.hex() for k, v in DATA.items()}, records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 override watcher and peer sender, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two builds")


if __name__ == "__main__":
    main()
