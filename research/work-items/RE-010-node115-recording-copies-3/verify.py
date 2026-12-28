#!/usr/bin/env python3
"""Compare sixteen more router copies in node #115 with rebuilt Rust.

The sources are those of seven earlier packets. Each copy is a build of its own, as a separate
crate, and no function of a build may stand for two addresses.
"""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
NAME = "RE-010-node115-{}"


def load(packet):
    spec = importlib.util.spec_from_file_location("copies3_" + packet.replace("-", "_"),
                                                  ITEMS / NAME.format(packet) / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


first = load("recording-copies")
wrappers, base, d, require = first.wrappers, first.base, first.d, first.require
place, imports, check = first.place, base.imports, base.check
PLT, GOT = first.PLT, first.GOT

HARNESS = first.LOGIC
VAL, RES = f"{HARNESS}/ad_val_ref/src/other.rs", f"{HARNESS}/ad_res_unit/src/other.rs"
BIN = ["--crate-type", "bin", "--edition", "2021", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes",
       "-Ccodegen-units=16", "-Clto=thin"]
LIB = ["--edition", "2021", "--crate-type", "rlib", "-Copt-level=3", "-Coverflow-checks=yes"]
VOTE = ["-O", "--edition=2021", "-Coverflow-checks=yes"]
# label: (packet, crate root, other files, library and its flags, crate flags)
BUILDS = {
    "evm": ("evm-handlers", "main.rs", (VAL,), None, BIN),
    "keys": ("empty-key-handlers", "handlers.rs", (f"{HARNESS}/ad_res_unit/src/main.rs", RES), None, BIN),
    "signer": ("signer-and-transfer-handlers", "main.rs", ("rates.rs", VAL), ("rates", LIB), BIN),
    "order": ("single-order-handlers", "main.rs", ("resolver.rs", VAL), ("resolver", LIB), BIN),
    "bole": ("system-bole-layout", "send.rs", (NAME.format("evm-handlers") + "/main.rs",
                                              "../../src/action-dispatch/src/system_bole.rs", VAL), None, BIN),
    "abstraction": ("user-abstraction", "main.rs", (VAL,), None, BIN),
    "votes": ("recording-copies-2", "vote.rs", (NAME.format("digest-votes") + "/recovery.rs",), ("recovery", ["--crate-type=lib", *VOTE]),
              [*VOTE, "-Clto=thin", "-Ccodegen-units=16", "--emit=obj"]),
}
RECOVER = ("recover", GOT, (0x64e0ad8, 0x1536a90))
AUTHORIZE, UPDATE = ("9authorize", PLT, 0x54edd90), ("6update", PLT, 0x560dd90)
APPROVE = ("7approve", PLT, 0x55f4580)

# start: (build, router, name, function, operands in order as (symbol part, relocation kind, destination))
COPIES = {
    0x534bc00: ("evm", "recording", "deployer_send_to_evm", "inner_58", [("6deploy", PLT, 0x55ce720)]),
    0x532fcd0: ("evm", "recording", "schedule_cancel", "inner_18", [("8schedule", PLT, 0x5569c10)]),
    0x53451d0: ("keys", "timed", "agent_set_abstraction", "inner_set", [("11abstraction", PLT, 0x560eb10)]),
    0x5345130: ("keys", "recording", "agent_set_abstraction", "inner_set", [("11abstraction", PLT, 0x560dd90)]),
    0x4e2b210: ("keys", "timed", "agent_enable_abstraction", "inner_enable", [("11abstraction", PLT, 0x560eb10)]),
    0x4e2b170: ("keys", "recording", "agent_enable_abstraction", "inner_enable", [("11abstraction", PLT, 0x560dd90)]),
    0x534b490: ("signer", "recording", "system_approve_builder_fee", "inner_70", [APPROVE]),
    0x58c2a80: ("signer", "recording", "convert_to_multi_sig", "inner_53",
                [("6decode", PLT, 0x5258e50), ("7convert", PLT, 0x5610500)]),
    0x58c12e0: ("signer", "recording", "approve_builder_fee", "inner_54",
                [("9parse_fee", GOT, (0x64e50c8, 0x421e240)), APPROVE]),
    0x5208890: ("order", "recording", "modify", "inner_12", [("5apply", PLT, 0x555f0d0)]),
    0x543a9c0: ("bole", "recording", "system_bole", "inner_56", [("4bole", PLT, 0x560ada0)]),
    0x5344df0: ("abstraction", "recording", "user_set_abstraction", "inner_77", [AUTHORIZE, UPDATE]),
    0x58c1fc0: ("abstraction", "recording", "user_portfolio_margin", "inner_76", [AUTHORIZE, UPDATE]),
    0x58c1c80: ("abstraction", "recording", "user_dex_abstraction", "inner_73", [AUTHORIZE, UPDATE]),
    0x5862560: ("votes", "timed", "l1_vote", "l1vote", [("4hash", PLT, 0x38d2920), RECOVER, ("7tracker", PLT, 0x5afa7f0)]),
    0x5869400: ("votes", "timed", "abci_vote", "abcivote",
                [("4hash", PLT, 0x38d2b00), RECOVER, ("7tracker", PLT, 0x5afadd0)]),
}


def crate(router):
    return f"{router}_ref"


TARGETS = {start: (name, f"_ZN{len(crate(router))}{crate(router)}{len(function)}{function}", plan)
           for start, (_, router, name, function, plan) in COPIES.items()}


def files(label):
    """The sources of one build. Two packets assemble their crate root from several files."""
    packet, root, extra, _, _ = BUILDS[label]
    if label in ("keys", "bole"):
        module = load(packet)
        out = {"main.rs": module.sources()} if label == "keys" else \
            {name: text.decode() for name, text in module.inputs().items()}
        return dict(out, **{"other.rs": (ITEMS / extra[-1]).read_text(encoding="utf-8")}), "main.rs"
    paths = [ITEMS / (n if "/" in n else f"{NAME.format(packet)}/{n}") for n in (root, *extra)]
    return {p.name: p.read_text(encoding="utf-8") for p in paths}, root


def compile_sources():
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp, args = Path(tmp), []
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline",
                        "-p", "ad_val_ref", "-p", "ad_res_unit"], cwd=ITEMS / HARNESS, check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps")))
        deps = tmp / "deps/release/deps"
        args += ["-L", f"dependency={deps}"]
        for name in ("eq_lib", "indexmap", "tikv_jemallocator"):
            lib, = deps.glob(f"lib{name}-*.rlib")
            args += ["--extern", f"{name}={lib}"]
        for label, router in dict.fromkeys(c[:2] for c in COPIES.values()):
            packet, _, _, library, flags = BUILDS[label]
            out = tmp / f"{label}-{router}"
            out.mkdir()
            texts, root = files(label)
            for name, text in texts.items():
                (out / name).write_text(text, encoding="utf-8")
            extern = []
            if library:
                name, options = library
                subprocess.run(["rustc", "+1.95.0", *options, "--crate-name", name, f"{name}.rs"], cwd=out, check=True)
                extern = ["--extern", f"{name}=lib{name}.rlib"]
            subprocess.run(["rustc", "+1.95.0", *flags, "--crate-name", crate(router), "-Awarnings", *args, *extern, root],
                           cwd=out, check=True)
            objects = [d.Object(p.read_bytes()) for p in sorted(out.glob(f"{crate(router)}.*.rcgu.o"))
                       if p.read_bytes()[:4] == b"\x7fELF"]
            rows += [dict(row, copy=router, source=f"{NAME.format(packet)}/{BUILDS[label][1]}")
                     for obj in objects for row in wrappers.functions(objects, obj)]
    return rows


# The shared functions() and main() use these. Sources are the files of the earlier packets.
base.HERE, base.TARGETS, base.DEPENDENCY, base.compile_sources = HERE, TARGETS, {}, compile_sources
base.COPIES = {start: router for start, (_, router, *_) in COPIES.items()}
base.SOURCES = tuple(dict.fromkeys(f"../{n}" if "/" in n else f"../{NAME.format(packet)}/{n}"
                                   for packet, root, extra, _, _ in BUILDS.values() for n in (root, *extra)))
wrappers.TARGETS = TARGETS

if __name__ == "__main__":
    base.main()
