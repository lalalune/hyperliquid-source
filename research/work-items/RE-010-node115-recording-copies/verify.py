#!/usr/bin/env python3
"""Compare the recording router's wrapper copies in node #115 with rebuilt Rust.

The sources are those of six earlier packets. The only change is one state field between 0xc0
and 0x7c0, which is 0xb70 bytes longer in these copies. Later fields move; earlier ones do not.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("recording_wrappers", ITEMS / "RE-010-node115-request-wrappers-2/verify.py")
wrappers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrappers)
base, d, u, require = wrappers.base, wrappers.d, wrappers.u, wrappers.require
place, imports, check = wrappers.place, base.imports, base.check
DATA, PLT, GOT = base.DATA, base.PLT, base.GOT
LONGER = 0xb70

NAME = "RE-010-node115-{}"
LOGIC = NAME.format("action-dispatch-logic-byte-matches") + "/harness"
OTHER = LOGIC + "/ad_val_ref/src/other.rs"
PROBE, AD = (base.HARNESS, "probe", "probe"), (ITEMS / LOGIC, "ad_val_ref", "ad_val_ref")
# packet, crate root, file with the state type, length of the changed field, (harness, package, crate), other files
BUILDS = [
    ("router-request-wrappers", "main.rs", "types.rs", "0xb2e", PROBE, ("far.rs", "near.rs")),
    ("request-wrappers-2", "main.rs", "types.rs", "0x754", PROBE, ("inner.rs",)),
    ("fee-trial-sub-account", "fee_trial.rs", "fee_trial.rs", "0x7d8 - 0x6c", PROBE, ()),
    ("fee-trial-sub-account", "sub_account.rs", "sub_account.rs", "0x3c58", PROBE, ()),
    ("evm-handlers", "main.rs", "main.rs", "0xb78 - 0xc0", AD, (OTHER,)),
    ("margin-handlers", "main.rs", "main.rs", "0x7c0 - 0xa0", AD, ("resolver.rs",)),
    ("single-order-handlers", "main.rs", "main.rs", "0x7c0 - 0xa0", AD, ("resolver.rs", OTHER)),
]

MALLOC, MEMCPY = ("malloc", GOT, (0x64df480, 0x6355830)), ("memcpy", GOT, (0x64df508, "memcpy"))
ALLOC_ERROR = ("handle_error", GOT, (0x64df498, 0x141e264))
CLONE, LOCATION = ("clone_subtree", PLT, 0x523bda0), ("anon.", DATA, 0x64a3eb8)
UNWRAP, ASSET = ("unwrap_failed", GOT, (0x64df830, 0x1680c10)), (GOT, (0x64e5b38, 0x46aac00))

# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x59d79e0: ("gov_vote", "5probe8gov_vote", [("gov_vote_inner", GOT, (0x64e5bc0, 0x3c33f10))]),
    0x58c06e0: ("link", "5probe4link", [("link_finish", GOT, (0x64e7a80, 0x469fe90)),
                                        ("link_start", PLT, 0x5611a20)]),
    0x58c39e0: ("finalized", "5probe9finalized",
                [CLONE, ("finalized_inner", GOT, (0x64e6dd0, 0x44d7f10)), LOCATION, UNWRAP]),
    0x5aad630: ("csigner", "5probe7csigner", [("is_validator", GOT, (0x64e7738, 0x3c3b2b0)),
                                              ("csigner_inner", GOT, (0x64e7740, 0x3c3c260))]),
    0x58c2e10: ("sign_validators", "5probe15sign_validators",
                [CLONE, ("sign_inner", GOT, (0x64e6d50, 0x44d69f0)), LOCATION, UNWRAP]),
    0x58c1690: ("l1_status", "5probe15l1_status_timed",
                [("memcmp", GOT, (0x64dfb50, "memcmp")), ("6insert", PLT, 0x4dd8960)]),
    0x5133510: ("start_fee_trial", "5probe15start_fee_trial",
                [("hash_key", PLT, 0x4717440), ("find_index", PLT, 0x3ed25b0), ("master", PLT, 0x4716880),
                 ("start_trial", GOT, (0x64e50b8, 0x3c18390))]),
    0x4d527c0: ("sub_account_modify", "5probe18sub_account_modify",
                [MALLOC, MEMCPY, ("modify_inner", GOT, (0x64e6a58, 0x366b0d0)), ALLOC_ERROR]),
    0x532fc60: ("evm_user_modify", "10ad_val_ref8inner_65", [("entry", PLT, 0x4dc91f0),
                                                             ("or_default", PLT, 0x4da56b0)]),
    0x50a5ce0: ("finalize_evm_contract", "10ad_val_ref8inner_67", [("finalize", PLT, 0x55c6d50)]),
    0x514d960: ("update_isolated_margin", "10ad_val_ref8inner_37", [("", *ASSET), ("", PLT, 0x556bc00)]),
    0x514ba20: ("update_leverage", "10ad_val_ref8inner_39", [("", *ASSET), ("", PLT, 0x556a2a0)]),
    0x543ac80: ("twap_cancel", "10ad_val_ref8inner_35", [("", *ASSET), ("", PLT, 0x556e360)]),
}


def files(packet, root, state, length, extra):
    """The packet's sources with one state field made 0xb70 bytes longer."""
    out = {}
    for name in dict.fromkeys((root, state, *extra)):
        path = ITEMS / name if "/" in name else ITEMS / NAME.format(packet) / name
        text = path.read_text()
        if name == state:
            # The length appears in the type and may appear again in an initialiser.
            require(1 <= text.count(f"; {length}]") <= 2, f"{packet} state field")
            text = text.replace(f"; {length}]", f"; {length} + {LONGER:#x}]")
            # These assertions state the unchanged offsets.
            text = re.sub(r"(?m)^ *assert!\([^\n]*!\(State,[^\n]*\n", "", text)
        out[Path(name).name] = text
    return out


def compile_sources():
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp, libs = Path(tmp), {}
        for number, (packet, root, state, length, (harness, package, crate), extra) in enumerate(BUILDS):
            if harness not in libs:
                target = tmp / package
                subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline",
                                "-p", package], cwd=harness, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
                deps = target / "release/deps"
                names = ("tikv_jemallocator",) if package == "probe" else ("eq_lib", "indexmap", "tikv_jemallocator")
                libs[harness] = ["-L", f"dependency={deps}"]
                for name in names:
                    lib, = deps.glob(f"lib{name}-*.rlib")
                    libs[harness] += ["--extern", f"{name}={lib}"]
            out = tmp / str(number)
            out.mkdir()
            for name, text in files(packet, root, state, length, extra).items():
                (out / name).write_text(text)
            args = [*libs[harness]]
            if "resolver.rs" in extra:
                subprocess.run(["rustc", "+1.95.0", "--crate-name", "resolver", "--edition", "2021", "--crate-type",
                                "rlib", "-Copt-level=3", "-Coverflow-checks=yes", "resolver.rs"], cwd=out, check=True)
                args += ["--extern", "resolver=libresolver.rlib"]
            flags = [crate if f == "probe" else f for f in base.FLAGS]
            subprocess.run(["rustc", "+1.95.0", *flags, "-Awarnings", *args, root], cwd=out, check=True)
            objects = [d.Object(p.read_bytes()) for p in sorted(out.glob(f"{crate}.*.rcgu.o"))
                       if p.read_bytes()[:4] == b"\x7fELF"]
            for row in (r for obj in objects for r in wrappers.functions(objects, obj)):
                rows.append(dict(row, copy="recording", source=f"{NAME.format(packet)}/{root}"))
    return rows


# The shared functions() and main() use these. Sources are the files of the earlier packets.
SOURCES = tuple(dict.fromkeys(name if "/" in name else f"{NAME.format(packet)}/{name}"
                              for packet, root, state, _, _, extra in BUILDS for name in (root, state, *extra)))
base.HERE, base.TARGETS, base.DEPENDENCY, base.compile_sources = HERE, TARGETS, {}, compile_sources
base.SOURCES = tuple(f"../{name}" for name in SOURCES)
wrappers.TARGETS = TARGETS
base.COPIES = dict.fromkeys(TARGETS, "recording")

if __name__ == "__main__":
    base.main()
