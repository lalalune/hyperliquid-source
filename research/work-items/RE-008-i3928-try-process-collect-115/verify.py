#!/usr/bin/env python3
"""Rebuild probe.rs and compare four complete #115 core::iter::adapters::try_process bodies.

try_process is the std helper behind iter.collect::<Result<Vec<T>, E>>(). The probe uses
stand-in element and error types that only reproduce the layouts the node uses (element size,
drop glue, a 418-variant error enum whose Ok niche is 0x1a2). The bodies are rust-core code;
the stand-in types are not claims about the real type names in the node.

Uses the batch-1 rlib verifier with -Crelocation-model=pic, a deterministic double build,
R_X86_64_RELATIVE GOT slot checks, and byte/destination/source negative controls.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_1", HERE.parent / "RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require = base.require

PLT32, GOTPCREL = base.PLT32, base.GOTPCREL
SDALLOCX = 0x64DF4A0
PANIC_CLEANUP = 0x64DF4C0
UNWIND = 0x63F0A50
RESULT_DROP = 0x3D57B80

FLAGS = [
    "--edition=2024",
    "--crate-type=rlib",
    "--crate-name=p",
    "-Copt-level=3",
    "-Coverflow-checks=yes",
    "-Ccodegen-units=16",
    "-Crelocation-model=pic",
]

SLOTS = dict([
    (SDALLOCX, 0x635DE30),
    (PANIC_CLEANUP, 0x1680CAB),
])

TRIGGERS = dict(
    t_e="try_process_string_tmpl",
    t_a="try_process_string",
    t_d="try_process_string_string_u64",
    t_c="try_process_string_string",
)

COLLECT = "in_place_collect"
base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = dict(
    try_process_string_tmpl=(0x3D5BFE0, 0x3D5C17B, [
        (0x4C, PLT32, COLLECT, 0x3D5E3F0, "in-place collect (from_iter_in_place)"),
        (0xC6, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0xDF, PLT32, "drop_in_place", 0x3D94740, "drop_in_place of the 128-byte element payload"),
        (0x114, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x13E, PLT32, "drop_in_place", RESULT_DROP, "drop_in_place of the residual error"),
        (0x146, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
        (0x160, PLT32, "drop_in_place", 0x3D85DB0, "drop_in_place of the (String, payload) element"),
        (0x177, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x189, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x191, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x197, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
    ]),
    try_process_string=(0x3D5C180, 0x3D5C2D3, [
        (0x4C, PLT32, COLLECT, 0x3D5CCF0, "in-place collect (from_iter_in_place)"),
        (0xCC, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x117, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x141, PLT32, "drop_in_place", RESULT_DROP, "drop_in_place of the residual error"),
        (0x149, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x14F, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
    ]),
    try_process_string_string_u64=(0x3D5C2E0, 0x3D5C453, [
        (0x64, PLT32, COLLECT, 0x3DB7110, "in-place collect (from_iter)"),
        (0xE4, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x137, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x161, PLT32, "drop_in_place", RESULT_DROP, "drop_in_place of the residual error"),
        (0x169, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x16F, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
    ]),
    try_process_string_string=(0x3D5C460, 0x3D5C5C7, [
        (0x58, PLT32, COLLECT, 0x3DC4670, "in-place collect (from_iter)"),
        (0xD8, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x12B, GOTPCREL, "_rjem_sdallocx", SDALLOCX, "jemalloc dealloc"),
        (0x155, PLT32, "drop_in_place", RESULT_DROP, "drop_in_place of the residual error"),
        (0x15D, PLT32, "_Unwind_Resume", UNWIND, "resume unwinding"),
        (0x163, GOTPCREL, "panicking", PANIC_CLEANUP, "panic_in_cleanup"),
    ]),
)

base.SOURCE_CONTROLS = [
    ("try_process_string", "    V417\n}", "    V417,\n    V418,\n    V419\n}"),
    ("try_process_string_tmpl",
     "    pub pad: [u64; 5],\n}\n#[unsafe(no_mangle)]\npub fn t_e(v: Vec<(String, u64)>) -> Result<Vec<(String, Tmpl)>, E> {\n    v.into_iter().map(|(s, x)| if x > 3 { Err(E::V344) } else { Ok((s, unsafe { std::mem::transmute::<[u64; 16], Tmpl>(black_box([x; 16]",
     "    pub pad: [u64; 6],\n}\n#[unsafe(no_mangle)]\npub fn t_e(v: Vec<(String, u64)>) -> Result<Vec<(String, Tmpl)>, E> {\n    v.into_iter().map(|(s, x)| if x > 3 { Err(E::V344) } else { Ok((s, unsafe { std::mem::transmute::<[u64; 17], Tmpl>(black_box([x; 17]"),
    ("try_process_string_string_u64",
     "(String, String, u64)>, E> {\n    v.into_iter().map(|x| if x > *c + *d + *e { Err(E::V344) } else { Ok((x.to_string(), String::new(), x)) })",
     "(String, String, u64, u64)>, E> {\n    v.into_iter().map(|x| if x > *c + *d + *e { Err(E::V344) } else { Ok((x.to_string(), String::new(), x, x)) })"),
    ("try_process_string_string",
     "Vec<(String, String)>, E> {\n    v.into_iter().map(|x| if x > *c { Err(E::V344) } else { Ok((x.to_string(), String::new())) })",
     "Vec<(String, String, String)>, E> {\n    v.into_iter().map(|x| if x > *c { Err(E::V344) } else { Ok((x.to_string(), String::new(), String::new())) })"),
]


def check_bindings(name, target, relocations):
    """Every compiler relocation must have the planned kind, callee and target destination.

    GOTPCREL fields sit either in call [rip+slot] (ff 15) or in mov reg, [rip+slot] (8b /r).
    """
    start, _, plan = base.FUNCTIONS[name]
    require(len(relocations) == len(plan), f"{name} relocation count")
    for (at, kind, addend, symbol), (offset, want, fragment, address, _) in zip(relocations, plan):
        require((at, kind, addend) == (offset, want, -4) and fragment in symbol, f"{name} relocation")
        if kind == PLT32:
            require(target[at - 1] == 0xE8, f"{name} opcode")
        else:
            require(target[at - 2:at] == b"\xff\x15" or target[at - 2] == 0x8B, f"{name} opcode")
        require(start + at + 4 + struct.unpack_from("<i", target, at)[0] == address, f"{name} destination")


def build(source):
    """Build the rlib and resolve each try_process instance through the single call in its trigger."""
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "probe.rs").write_text(source)
        subprocess.run(
            ["rustc", "+1.95.0", *FLAGS, "probe.rs", "-o", "libp.rlib"],
            cwd=folder, check=True, capture_output=True, text=True,
        )
        objects = [base.Object(m) for m in base.members((folder / "libp.rlib").read_bytes())]
    funcs = dict()
    for obj in objects:
        for sym in obj.symbols:
            name = sym[0] if isinstance(sym, tuple) else sym
            if name in TRIGGERS or "try_process" in name:
                res = obj.function(name)
                if res is not None:
                    funcs[name] = res
    found = dict()
    for trig, logical in TRIGGERS.items():
        require(trig in funcs, f"missing trigger {trig}")
        callees = [s for _, _, _, s in funcs[trig][1] if "try_process" in s]
        require(len(callees) == 1, f"{trig}: expected 1 try_process callee, got {callees}")
        require(callees[0] in funcs, f"missing callee {callees[0]}")
        found[logical] = funcs[callees[0]]
    require(len(set(id(v) for v in found.values())) == len(TRIGGERS), "duplicate try_process symbol")
    return found


def check_slots():
    """Verify every R_X86_64_RELATIVE GOT slot the bodies load through."""
    node = base.Node()
    for slot, target in SLOTS.items():
        require(node.relative(slot) == target, f"GOT slot {slot:#x}")


base.build = build
base.check_bindings = check_bindings

if __name__ == "__main__":
    check_slots()
    base.main()
