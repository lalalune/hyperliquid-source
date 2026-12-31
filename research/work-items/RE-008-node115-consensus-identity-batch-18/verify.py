"""RE-008 #3926. Rebuild the status, stakes and buffer channel drops and compare whole #115 FDEs."""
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
# Build: codegen units of the message crate, and whether it has the users behind cfg(more).
UNITS = {"two": (2, []), "six": (6, []), "eight": (8, []), "four_more": (4, ["--cfg=more"]),
         "eight_more": (8, ["--cfg=more"])}
BUILDS = {name: ([a.replace("-units=3", f"-units={units}") for a in ends.MESSAGES]+more,
                 [a.replace("=senders", f"={name}") for a in ends.CHANNELS["senders"]])
          for name, (units, more) in UNITS.items()}
# GOT slot: function named by its relative relocation.
SLOTS = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64e01e8: 0x5ce57c0, 0x64e01f8: 0x5bb59d0,
         0x64e4ca8: 0x5a8c0f0, 0x64e6eb0: 0x5a8c0f0, 0x64e6f00: 0x5a8d900, 0x64e71d8: 0x5a8ddf0,
         0x64e71e8: 0x5a8bdb0, 0x64e72d0: 0x5a8d6d0, 0x64e72e8: 0x5a8d490, 0x64ebfa0: 0x5a8ee10,
         0x64ebfa8: 0x5a8ee80}
# Bytes of one value, by the Tx::close that allocates its 32-value blocks.
PAYLOAD = {0x581c340: 8, 0x581c6c0: 16, 0x581b8c0: 24, 0x581bc40: 48, 0x581c500: 64, 0x581ba80: 176}
# Symbol name in the rebuilt object: the only #115 addresses it may stand for.
ROLES = {
    "10dying_next": [0x2445350, 0x2447f90, 0x2448aa0, 0x51dda90],
    "collections..btree": [0x246e3a0],
    "BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop": [0x2474d20],
    "drop_in_place$LT$messages..L1Map$LT$$u5b$u8$u3b$$u20$20$u5d$$C$u64$GT$$GT$": [0x2777340, 0x2c89100, 0x2ddc7b0],
    "drop_in_place$LT$core..option..Option$LT$messages..Stakes$GT$$GT$": [0x2784440, 0x2e064e0],
    "list11Tx$LT$T$GT$5close": [0x581b8c0, 0x581ba80, 0x581bc40, 0x581c340, 0x581c500, 0x581c6c0],
    "drop_in_place$LT$messages..Tc$GT$": [0x59532f0],
    "drop_in_place$LT$core..option..Option$LT$messages..Qc$GT$$GT$": [0x5957530],
    "drop_in_place$LT$tokio..sync..mpsc..unbounded..UnboundedReceiver$LT$messages..Task$GT$$GT$": [0x5a3b0b0],
    "drop_in_place$LT$messages..Counted$LT$tokio..sync..mpsc..unbounded..UnboundedSender$LT$messages..Numbered$LT$alloc..sync..Arc$LT$alloc..vec..Vec$LT$u8$GT$$GT$$GT$$GT$$GT$$GT$":
        [0x5a3bd90],
    "drop_in_place$LT$tokio..sync..mpsc..unbounded..UnboundedReceiver$LT$messages..Numbered$LT$alloc..sync..Arc$LT$alloc..vec..Vec$LT$u8$GT$$GT$$GT$$GT$$GT$":
        [0x5a406d0],
    "drop_in_place$LT$messages..Counted$LT$tokio..sync..mpsc..unbounded..UnboundedSender$LT$alloc..sync..Arc$LT$alloc..vec..Vec$LT$u8$GT$$GT$$GT$$GT$$GT$":
        [0x5a55620],
    "drop_in_place$LT$tokio..sync..mpsc..unbounded..UnboundedReceiver$LT$alloc..sync..Arc$LT$alloc..vec..Vec$LT$u8$GT$$GT$$GT$$GT$":
        [0x5a5cf00],
    "Guard$LT$T$C$S$GT$5drain": [0x5aab740],
    "_Unwind_Resume": [0x63f0a50],
    "_rjem_sdallocx": [0x64df4a0],
    "panic_in_cleanup": [0x64df4c0],
    "notify_waiters": [0x64e01e8],
    "lock_slow": [0x64e01f8],
    "Arc$LT$T$C$A$GT$9drop_slow":
        [0x64e4ca8, 0x64e6eb0, 0x64e6f00, 0x64e71d8, 0x64e71e8, 0x64e72d0, 0x64e72e8, 0x64ebfa0, 0x64ebfa8],
}
# (role, build, symbol pattern, size): {#115 address: destination of each relocation in offset order}
FUNCTIONS = {
    ("drop Outputs", "two",
     r"drop_in_place\$LT\$messages\.\.Outputs\$GT\$17h",
     60): {
        0x5a55ca0: [0x5a3bd90, 0x5a55620, 0x5a55620, 0x63f0a50, 0x64df4c0],
    },
    ("drop Counted<UnboundedReceiver<Numbered<Bytes>>>", "two",
     r"drop_in_place\$LT\$messages\.\.Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedReceiver\$LT\$messages\.\.Numbered\$LT\$alloc\.\.sync\.\.Arc\$LT\$alloc\.\.vec\.\.Vec\$LT\$u8\$GT\$\$GT\$\$GT\$\$GT\$\$GT\$\$GT\$17h",
     84): {
        0x5a3bd30: [0x5a406d0, 0x64e6eb0, 0x64e6eb0, 0x63f0a50],
    },
    ("drop Counted<UnboundedReceiver<Bytes>>", "two",
     r"drop_in_place\$LT\$messages\.\.Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedReceiver\$LT\$alloc\.\.sync\.\.Arc\$LT\$alloc\.\.vec\.\.Vec\$LT\$u8\$GT\$\$GT\$\$GT\$\$GT\$\$GT\$17h",
     84): {
        0x5a555c0: [0x5a5cf00, 0x64e6eb0, 0x64e6eb0, 0x63f0a50],
    },
    ("drop Counted<UnboundedReceiver<Task>>", "two",
     r"drop_in_place\$LT\$messages\.\.Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedReceiver\$LT\$messages\.\.Task\$GT\$\$GT\$\$GT\$17h",
     84): {
        0x5a56dc0: [0x5a3b0b0, 0x64e6eb0, 0x64e6eb0, 0x63f0a50],
    },
    ("drop L1Map<Address, u64>", "two",
     r"drop_in_place\$LT\$messages\.\.L1Map\$LT\$\$u5b\$u8\$u3b\$\$u20\$20\$u5d\$\$C\$u64\$GT\$\$GT\$17h",
     171): {
        0x22fe120: [0x64df4a0, 0x2445350],
    },
    ("drop UnboundedSender<Task>", "two",
     r"drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Task\$GT\$\$GT\$17h",
     171): {
        0x5a3a4a0: [0x581c500, 0x64e6f00, 0x64e6f00, 0x63f0a50, 0x64df4c0],
    },
    ("drop UnboundedSender<Stored>", "two",
     r"drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Stored\$GT\$\$GT\$17h",
     171): {
        0x5a3c560: [0x581bc40, 0x64e72e8, 0x64e72e8, 0x63f0a50, 0x64df4c0],
    },
    ("drop UnboundedSender<Numbered<Bytes>>", "two",
     r"drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Numbered\$LT\$alloc\.\.sync\.\.Arc\$LT\$alloc\.\.vec\.\.Vec\$LT\$u8\$GT\$\$GT\$\$GT\$\$GT\$\$GT\$17h",
     171): {
        0x5a40070: [0x581b8c0, 0x64ebfa0, 0x64ebfa0, 0x63f0a50, 0x64df4c0],
    },
    ("drop UnboundedSender<Bytes>", "two",
     r"drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$alloc\.\.sync\.\.Arc\$LT\$alloc\.\.vec\.\.Vec\$LT\$u8\$GT\$\$GT\$\$GT\$\$GT\$17h",
     171): {
        0x5a5be80: [0x581c340, 0x64ebfa8, 0x64ebfa8, 0x63f0a50, 0x64df4c0],
    },
    ("drop Option<Qc>", "six",
     r"drop_in_place\$LT\$core\.\.option\.\.Option\$LT\$messages\.\.Qc\$GT\$\$GT\$17h",
     187): {
        0x2311670: [0x64df4a0, 0x2448aa0],
        0x5957530: [0x64df4a0, 0x51dda90],
    },
    ("drop SnapshotInner", "six",
     r"drop_in_place\$LT\$messages\.\.SnapshotInner\$GT\$17h",
     190): {
        0x2781da0: [0x2784440, 0x2447f90, 0x246e3a0, 0x63f0a50, 0x64df4c0],
        0x2dfe180: [0x2e064e0, 0x2447f90, 0x246e3a0, 0x63f0a50, 0x64df4c0],
    },
    ("drop Stakes", "four_more",
     r"drop_in_place\$LT\$messages\.\.Stakes\$GT\$17h",
     200): {
        0x2310be0: [0x64df4a0, 0x2474d20, 0x2447f90, 0x246e3a0, 0x63f0a50, 0x64df4c0],
        0x2abd2a0: [0x2474d20, 0x64df4a0, 0x2447f90, 0x246e3a0, 0x63f0a50, 0x64df4c0],
    },
    ("drop Counted<UnboundedSender<Frame>>", "two",
     r"drop_in_place\$LT\$messages\.\.Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Frame\$GT\$\$GT\$\$GT\$17h",
     222): {
        0x5a3a1e0: [0x581c6c0, 0x64e71d8, 0x64e6eb0, 0x64e71d8, 0x64e6eb0, 0x63f0a50, 0x64df4c0],
    },
    ("drop Counted<UnboundedSender<Numbered<Bytes>>>", "two",
     r"drop_in_place\$LT\$messages\.\.Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Numbered\$LT\$alloc\.\.sync\.\.Arc\$LT\$alloc\.\.vec\.\.Vec\$LT\$u8\$GT\$\$GT\$\$GT\$\$GT\$\$GT\$\$GT\$17h",
     222): {
        0x5a3bd90: [0x581b8c0, 0x64ebfa0, 0x64e6eb0, 0x64ebfa0, 0x64e6eb0, 0x63f0a50, 0x64df4c0],
    },
    ("drop Counted<UnboundedSender<u64>>", "two",
     r"drop_in_place\$LT\$messages\.\.Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$u64\$GT\$\$GT\$\$GT\$17h",
     222): {
        0x5a50500: [0x581c340, 0x64e72d0, 0x64e6eb0, 0x64e72d0, 0x64e6eb0, 0x63f0a50, 0x64df4c0],
    },
    ("drop Counted<UnboundedSender<Bytes>>", "two",
     r"drop_in_place\$LT\$messages\.\.Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$alloc\.\.sync\.\.Arc\$LT\$alloc\.\.vec\.\.Vec\$LT\$u8\$GT\$\$GT\$\$GT\$\$GT\$\$GT\$17h",
     222): {
        0x5a55620: [0x581c340, 0x64ebfa8, 0x64e6eb0, 0x64ebfa8, 0x64e6eb0, 0x63f0a50, 0x64df4c0],
    },
    ("drop Counted<UnboundedSender<Task>>", "two",
     r"drop_in_place\$LT\$messages\.\.Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Task\$GT\$\$GT\$\$GT\$17h",
     222): {
        0x5a56e20: [0x581c500, 0x64e6f00, 0x64e6eb0, 0x64e6f00, 0x64e6eb0, 0x63f0a50, 0x64df4c0],
    },
    ("drop Option<Stakes>", "six",
     r"drop_in_place\$LT\$core\.\.option\.\.Option\$LT\$messages\.\.Stakes\$GT\$\$GT\$17h",
     232): {
        0x2784440: [0x64df4a0, 0x2474d20, 0x2447f90, 0x246e3a0, 0x63f0a50, 0x64df4c0],
        0x2e064e0: [0x64df4a0, 0x2474d20, 0x2447f90, 0x246e3a0, 0x63f0a50, 0x64df4c0],
    },
    ("drop Counted<UnboundedSender<PeerView>>", "eight_more",
     r"drop_in_place\$LT\$messages\.\.Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.PeerView\$GT\$\$GT\$\$GT\$17h",
     238): {
        0x4de6f50: [0x581ba80, 0x64e71e8, 0x64e4ca8, 0x64e71e8, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
    ("drop Counted<UnboundedSender<Stored>>", "eight",
     r"drop_in_place\$LT\$messages\.\.Counted\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedSender\$LT\$messages\.\.Stored\$GT\$\$GT\$\$GT\$17h",
     238): {
        0x4f35570: [0x581bc40, 0x64e72e8, 0x64e4ca8, 0x64e72e8, 0x64e4ca8, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
    ("drop UnboundedReceiver<Numbered<Bytes>>", "two",
     r"drop_in_place\$LT\$tokio\.\.sync\.\.mpsc\.\.unbounded\.\.UnboundedReceiver\$LT\$messages\.\.Numbered\$LT\$alloc\.\.sync\.\.Arc\$LT\$alloc\.\.vec\.\.Vec\$LT\$u8\$GT\$\$GT\$\$GT\$\$GT\$\$GT\$17h",
     351): {
        0x5a406d0: [0x64e01e8, 0x5aab740, 0x5aab740, 0x64ebfa0, 0x64e01f8, 0x5aab740, 0x64df4c0, 0x64ebfa0,
            0x63f0a50, 0x64df4c0],
    },
    ("drop Status", "eight",
     r"drop_in_place\$LT\$messages\.\.Status\$GT\$17h",
     371): {
        0x2dfc880: [0x2e064e0, 0x2447f90, 0x64df4a0, 0x2445350, 0x246e3a0, 0x64df4c0, 0x2ddc7b0, 0x63f0a50,
            0x64df4c0],
    },
    ("drop Status", "six",
     r"drop_in_place\$LT\$messages\.\.Status\$GT\$17h",
     372): {
        0x2780660: [0x2784440, 0x2447f90, 0x64df4a0, 0x2445350, 0x246e3a0, 0x64df4c0, 0x2777340, 0x63f0a50,
            0x64df4c0],
    },
    ("drop Parent", "six",
     r"drop_in_place\$LT\$messages\.\.Parent\$GT\$17h",
     411): {
        0x5953e40: [0x59532f0, 0x64df4a0, 0x51dda90, 0x51dda90, 0x5957530, 0x63f0a50, 0x64df4c0],
    },
    ("drop Status", "eight",
     r"drop_in_place\$LT\$messages\.\.Status\$GT\$17h",
     585): {
        0x2cab640: [0x64df4a0, 0x2474d20, 0x2447f90, 0x2447f90, 0x64df4a0, 0x2445350, 0x246e3a0, 0x64df4c0,
            0x246e3a0, 0x2c89100, 0x63f0a50, 0x64df4c0, 0x64df4c0],
    },
}
# One call path from each function up to a function of the consensus closure packet.
PATHS = {
    0x22fe120: [0x230bc90, 0x2a95520, 0x2af0660], 0x2310be0: [0x2abc3f0, 0x2af7150],
    0x2311670: [0x2313280, 0x2aba920, 0x2af77f0], 0x2780660: [0x2786470, 0x2e098e0],
    0x2781da0: [0x2702800, 0x232b210, 0x2706b60, 0x2b6aea0, 0x27005e0, 0x2af8be0],
    0x2784440: [0x2780660, 0x2786470, 0x2e098e0], 0x2abd2a0: [0x2af6580, 0x2af7150],
    0x2cab640: [0x2c99f50, 0x2af77f0], 0x2dfc880: [0x2e098e0], 0x2dfe180: [0x2e098e0], 0x2e064e0: [0x2e098e0],
    0x4de6f50: [0x2af45f0, 0x2af0660], 0x4f35570: [0x4faf560],
    0x5953e40: [0x594e120, 0x59ce170, 0x4fae2f0, 0x59f73d0],
    0x5957530: [0x5953e40, 0x594e120, 0x59ce170, 0x4fae2f0, 0x59f73d0], 0x5a3a1e0: [0x5a3aaf0, 0x5a7b2c0],
    0x5a3a4a0: [0x5a79040, 0x2af0660], 0x5a3bd30: [0x5a7c7d0, 0x2af0660], 0x5a3bd90: [0x5a7d380],
    0x5a3c560: [0x5ab72c0, 0x4faf560], 0x5a40070: [0x5a7c7d0, 0x2af0660], 0x5a406d0: [0x5a7c7d0, 0x2af0660],
    0x5a50500: [0x5a794a0], 0x5a555c0: [0x5a7dce0], 0x5a55620: [0x5a7d380], 0x5a55ca0: [0x5a7d380],
    0x5a56dc0: [0x5a79040, 0x2af0660], 0x5a56e20: [0x5a79730], 0x5a5be80: [0x5a7c7d0, 0x2af0660],
}


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    tasks.HERE, tasks.BUILDS, tasks.SLOTS, tasks.PAYLOAD = HERE, BUILDS, SLOTS, PAYLOAD
    tasks.ROLES, tasks.FUNCTIONS, tasks.TABLES, drops.PATHS = ROLES, FUNCTIONS, {}, PATHS
    sizes = tasks.blocks(target)
    records, code, _ = tasks.rebuild(target)
    check((records, code, {}) == tasks.rebuild(target), "two fresh builds")
    result = dict(target_sha256=SHA, vendor=ends.VENDOR, manifest=ends.MANIFEST, builds=BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  got={hex(s): hex(d) for s, d in sorted(SLOTS.items())}, block_bytes=sizes,
                  call_paths=drops.paths(target, [r["start"] for r in records]), records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    for r in records:
        print(hex(r["start"]), r["role"], r["end"]-r["start"], "bytes,", r["comparison"]["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 consensus status and buffer channels, {len(records)} FDEs, {total} bytes,",
          f"{total} corruption controls, two builds")


if __name__ == "__main__":
    main()
