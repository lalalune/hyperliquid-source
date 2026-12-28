#!/usr/bin/env python3
"""RE-010 #3924 Wave 3: 8 callers & handler twins (timed/recording + admission twin).

Covers 8 previously unregistered node #115 .eh_frame FDEs (+9,108 B, 91/91 explicit
Rule-H bound relocations, 0 non-reloc diffs, 0 crates.io registry entries):
  1. 0x4553090 (477 B)  - admission::locate twin
  2. 0x5863ab0 (1455 B) - timed stream action caller
  3. 0x55f4d60 (1392 B) - timed wrapped action caller
  4. 0x55f4760 (1526 B) - recording wrapped action caller (3-variant Ctx + recorder at +0x7c0)
  5. 0x560fa10 (1381 B) - timed cvalidator handler [17]
  6. 0x560ff80 (1405 B) - recording cvalidator handler [17]
  7. 0x58c0ca0 (736 B)  - timed usd_class_transfer handler [51]
  8. 0x58c0f80 (736 B)  - recording usd_class_transfer handler [51]
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"

def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

wver = _load("wver_w3", PACKETS / "RE-010-node115-wrapped-action-caller/verify.py")
saver = _load("saver_w3", PACKETS / "RE-010-node115-stream-action-caller/verify.py")
d = wver.d
require = d.require

PLT32, PC32, GOTPCREL = 4, 2, 9

DFL_RS = """#![allow(dead_code)]
use std::sync::LazyLock;
#[derive(Clone, Copy, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Class { A, B, C, D, E }
#[repr(C)]
pub struct Account { pub head: [u64; 7], pub word: u32, pub class: Class }
pub static DEFAULT_ACCOUNT: LazyLock<Account> = LazyLock::new(|| {
    std::hint::black_box(Account { head: [0; 7], word: 0, class: Class::A })
});
"""

# (id_suffix, label, start, end, relocs: [(offset, kind, symbol_substr, dest_va)])
SPECS = [
    ("admission-locate-4553090", "Action dispatch admission::locate twin at 0x4553090", 0x4553090, 0x455326d, [
        (0x44, GOTPCREL, "memcmp", 0x64dfb50),
        (0xe3, GOTPCREL, "memcmp", 0x64dfb50),
        (0x110, GOTPCREL, "memcmp", 0x64dfb50),
        (0x180, GOTPCREL, "memcmp", 0x64dfb50),
        (0x1ae, GOTPCREL, "memcmp", 0x64dfb50),
    ]),
    ("timed-stream-caller-5863ab0", "Action dispatch timed stream caller at 0x5863ab0", 0x5863ab0, 0x586405f, [
        (0x5a, GOTPCREL, "memcpy", 0x64df508),
        (0x7f, GOTPCREL, "memcpy", 0x64df508),
        (0x292, GOTPCREL, "weight", 0x64e4f20),
        (0x2cd, PLT32, "4hash17h", 0x4ef4560),
        (0x2fe, PLT32, "4find17h", 0x4eff000),
        (0x36d, PLT32, "6router17h", 0x54a3a00),
        (0x3b5, PLT32, "6router17h", 0x54a3a00),
        (0x3e0, GOTPCREL, "success_reply", 0x64e6420),
        (0x432, PLT32, "10or_default17h", 0x582c250),
        (0x4dc, PLT32, "8describe17h", 0x4e4c690),
        (0x502, PLT32, "ActionError", 0x5951270),
        (0x548, PLT32, "IntoIter", 0x59d02b0),
        (0x56a, PLT32, "ActionError", 0x5951270),
        (0x572, GOTPCREL, "panic_in_cleanup", 0x64df4c0),
        (0x582, PLT32, "probe..Action", 0x59520e0),
        (0x597, PLT32, "IntoIter", 0x59d02b0),
        (0x59f, PLT32, "_Unwind_Resume", 0x63f0a50),
        (0x5a5, GOTPCREL, "panic_in_cleanup", 0x64df4c0),
        (0x5ab, GOTPCREL, "panic_in_cleanup", 0x64df4c0),
    ]),
    ("timed-wrapped-caller-55f4d60", "Action dispatch timed wrapped caller at 0x55f4d60", 0x55f4d60, 0x55f52d0, [
        (0x9d, PLT32, "4hash17h", 0x4717440),
        (0xb1, PLT32, "12get_index_of17h", 0x3ed25b0),
        (0x1f8, GOTPCREL, "preflight", 0x64e7e98),
        (0x225, GOTPCREL, "weight", 0x64e4f20),
        (0x24c, PLT32, "4hash17h", 0x4ef4560),
        (0x2a0, PLT32, "4find17h", 0x4eff000),
        (0x355, PLT32, "6router17h", 0x54a3a00),
        (0x390, PLT32, "10or_default17h", 0x582c250),
        (0x522, PLT32, "6router17h", 0x54a3a00),
        (0x53f, PC32, "anon.", 0x6493b30),
        (0x54e, GOTPCREL, "panic_bounds_check", 0x64df620),
        (0x55e, PLT32, "drop_in_place$LT$core..result..Result$LT$core..option..Option", 0x5626580),
        (0x566, PLT32, "_Unwind_Resume", 0x63f0a50),
        (0x56c, GOTPCREL, "panic_in_cleanup", 0x64df4c0),
    ]),
    ("recording-wrapped-caller-55f4760", "Action dispatch recording wrapped caller at 0x55f4760", 0x55f4760, 0x55f4d56, [
        (0xa9, PLT32, "4hash17h", 0x4717440),
        (0xc0, PLT32, "12get_index_of17h", 0x3ed25b0),
        (0x1fe, GOTPCREL, "preflight", 0x64e7e98),
        (0x22b, GOTPCREL, "weight", 0x64e4f20),
        (0x252, PLT32, "4hash17h", 0x4ef4560),
        (0x2a6, PLT32, "4find17h", 0x4eff000),
        (0x35c, PLT32, "6router17h", 0x54a2f90),
        (0x397, PLT32, "10or_default17h", 0x582c250),
        (0x52d, PLT32, "6router17h", 0x54a2f90),
        (0x54e, GOTPCREL, "record", 0x64ebc68),
        (0x5b0, PC32, "anon.", 0x6493b30),
        (0x5bf, GOTPCREL, "panic_bounds_check", 0x64df620),
        (0x5cc, PLT32, "drop_in_place$LT$core..result..Result$LT$probe..Success", 0x5620aa0),
        (0x5d4, GOTPCREL, "panic_in_cleanup", 0x64df4c0),
        (0x5e4, PLT32, "drop_in_place$LT$core..result..Result$LT$core..option..Option", 0x5626580),
        (0x5ec, PLT32, "_Unwind_Resume", 0x63f0a50),
        (0x5f2, GOTPCREL, "panic_in_cleanup", 0x64df4c0),
    ]),
    ("timed-cvalidator-560fa10", "Action dispatch timed cvalidator handler [17] at 0x560fa10", 0x560fa10, 0x560ff75, [
        (0xcf, GOTPCREL, "current_signer", 0x64e4f48),
        (0x147, PC32, ".data.rel.ro", 0x64aa680),
        (0x155, GOTPCREL, "permits_signer_change", 0x64e7f00),
        (0x1a5, GOTPCREL, "memcmp", 0x64dfb50),
        (0x357, PLT32, "drop_error", 0x5630000),
        (0x383, GOTPCREL, "undelegated_balance", 0x64e7f08),
        (0x3c9, PLT32, "clone", 0x5659f70),
        (0x3fe, GOTPCREL, "apply_action", 0x64e7f10),
        (0x4b8, PLT32, "delegate", 0x55fbb50),
        (0x53f, PLT32, "drop_error", 0x5630000),
    ]),
    ("recording-cvalidator-560ff80", "Action dispatch recording cvalidator handler [17] at 0x560ff80", 0x560ff80, 0x56104fd, [
        (0xcf, GOTPCREL, "current_signer", 0x64e4f48),
        (0x147, PC32, ".data.rel.ro", 0x64aa680),
        (0x155, GOTPCREL, "permits_signer_change", 0x64e7f00),
        (0x1a5, GOTPCREL, "memcmp", 0x64dfb50),
        (0x357, PLT32, "drop_error", 0x5630000),
        (0x383, GOTPCREL, "undelegated_balance", 0x64e7f08),
        (0x3c9, PLT32, "clone", 0x5659f70),
        (0x3fe, GOTPCREL, "apply_action", 0x64e7f10),
        (0x4d0, PLT32, "delegate", 0x55f4020),
        (0x557, PLT32, "drop_error", 0x5630000),
    ]),
    ("timed-usd-class-transfer-58c0ca0", "Action dispatch timed usd_class_transfer handler [51] at 0x58c0ca0", 0x58c0ca0, 0x58c0f80, [
        (0x41, GOTPCREL, "parse", 0x64e50c0),
        (0x8f, PLT32, "owner", 0x54edf00),
        (0xe2, PLT32, "Users3get", 0x4ef4480),
        (0xe9, GOTPCREL, "DEFAULT_ACCOUNT", 0x64e71a8),
        (0x224, PC32, "anon.", 0x64aa698),
        (0x22b, PC32, "anon.", 0x64aa6c0),
        (0x241, GOTPCREL, "Once4call", 0x64df9f0),
        (0x284, PLT32, "inner", 0x54f3980),
    ]),
    ("recording-usd-class-transfer-58c0f80", "Action dispatch recording usd_class_transfer handler [51] at 0x58c0f80", 0x58c0f80, 0x58c1260, [
        (0x41, GOTPCREL, "parse", 0x64e50c0),
        (0x8f, PLT32, "owner", 0x54edd90),
        (0xe2, PLT32, "Users3get", 0x4ef4480),
        (0xe9, GOTPCREL, "DEFAULT_ACCOUNT", 0x64e71a8),
        (0x224, PC32, "anon.", 0x64aa698),
        (0x22b, PC32, "anon.", 0x64aa6c0),
        (0x241, GOTPCREL, "Once4call", 0x64df9f0),
        (0x284, PLT32, "inner", 0x54f3b50),
    ]),
]

def _ensure_deps():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    target_w = work / "RE-010-node115-wrapped-action-caller/target"
    if not list((target_w / "release/deps").glob("libeq_lib-*.rlib")):
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "probe"],
            cwd=PACKETS / "RE-010-node115-wrapped-action-caller/harness",
            check=True,
            env=dict(os.environ, CARGO_TARGET_DIR=str(target_w), CARGO_BUILD_JOBS="4"),
        )
    deps_w = target_w / "release/deps"
    jem, = deps_w.glob("libtikv_jemallocator-*.rlib")
    return deps_w, jem

def build_all():
    deps_w, jem = _ensure_deps()
    work = ROOT / "work"
    built = {}

    # 1. admission-locate-4553090
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tp = Path(tmp)
        adm = (PACKETS / "RE-010-node115-dispatch-admission/native.rs").read_text(encoding="utf-8")
        (tp / "native.rs").write_text(adm, encoding="utf-8")
        subprocess.run([
            "rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "--emit=obj",
            "-Copt-level=3", "-Coverflow-checks=yes", "-Cpanic=unwind", "-Awarnings",
            "-o", str(tp / "native.o"), str(tp / "native.rs"),
        ], check=True)
        obj = d.Object((tp / "native.o").read_bytes())
        (sym,) = [f[0] for f in obj.functions if "locate" in f[0] and f[3] == 477]
        built["admission-locate-4553090"] = (obj.data[".text." + sym], list(obj.relocations(".text." + sym)), sym)

    # 2. timed-stream-caller-5863ab0
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tp = Path(tmp)
        sa = PACKETS / "RE-010-node115-stream-action-caller"
        for fn in ("main.rs", "types.rs"):
            (tp / fn).write_bytes((sa / fn).read_bytes())
        args = ["rustc", "+1.95.0", *saver.FLAGS, "-Awarnings", "-L", f"dependency={deps_w}"]
        for cr in ("indexmap", "tikv_jemallocator"):
            lib, = deps_w.glob(f"lib{cr}-*.rlib")
            args += ["--extern", f"{cr}={lib}"]
        subprocess.run([*args, "main.rs"], cwd=tmp, check=True)
        objs = [d.Object(p.read_bytes()) for p in tp.glob("probe.probe.*.rcgu.o")]
        (obj, sym), = [(o, f[0]) for o in objs for f in o.functions if saver.SYMBOL.match(f[0])]
        built["timed-stream-caller-5863ab0"] = (obj.data[".text." + sym], list(obj.relocations(".text." + sym)), sym)

    # 3. timed-wrapped-caller-55f4d60
    w_dir = PACKETS / "RE-010-node115-wrapped-action-caller"
    w_args = ["rustc", "+1.95.0", *wver.FLAGS, "-Awarnings", "-L", f"dependency={deps_w}"]
    for cr in wver.CRATES:
        lib, = deps_w.glob(f"lib{cr}-*.rlib")
        w_args += ["--extern", f"{cr}={lib}"]
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tp = Path(tmp)
        for fn in ("user.rs", "other.rs", "types.rs"):
            (tp / fn).write_bytes((w_dir / fn).read_bytes())
        ms = (w_dir / "main.rs").read_text(encoding="utf-8").replace("pub fn wrapped(", "fn wrapped(").replace(
            "    black_box(Exchange::wrapped as *const ());\n", ""
        )
        (tp / "main.rs").write_text(ms, encoding="utf-8")
        subprocess.run([*w_args, "main.rs"], cwd=tmp, check=True)
        objs = [d.Object(p.read_bytes()) for p in tp.glob("probe.probe.*.rcgu.o")]
        (obj, sym), = [(o, f[0]) for o in objs for f in o.functions if f[0].startswith(wver.SYMBOL)]
        built["timed-wrapped-caller-55f4d60"] = (obj.data[".text." + sym], list(obj.relocations(".text." + sym)), sym)

    # 4. recording-wrapped-caller-55f4760
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tp = Path(tmp)
        for fn in ("user.rs", "other.rs"):
            (tp / fn).write_bytes((w_dir / fn).read_bytes())
        types_rec = (w_dir / "types.rs").read_text(encoding="utf-8").replace(
            "    pub _d: [u8; 0x968 - 0x79],\n    pub usage: IndexMap<UsageKey, Usage, SipState>,",
            "    pub _d: [u8; 0x7c0 - 0x79],\n    pub recorder: [u8; 0xb70],\n    pub _d2: [u8; 0x968 - 0x7c0],\n    pub usage: IndexMap<UsageKey, Usage, SipState>,"
        ).replace(
            "            _d: [0; 0x968 - 0x79],",
            "            _d: [0; 0x7c0 - 0x79],\n            recorder: [0; 0xb70],\n            _d2: [0; 0x968 - 0x7c0],"
        ).replace(
            """    #[inline(always)]
    fn dispatch(&mut self, user: &User, action: &Action, nested: bool) -> Reply {
        if nested {
            return router(self, user, action);
        }
        self.dispatches = self.dispatches.saturating_add(1);
        self.active = true;
        let reply = router(self, user, action);
        self.active = false;
        reply
    }""",
            """    #[inline(always)]
    fn dispatch(&mut self, user: &User, action: &Action, hash: Option<&[u8; 32]>) -> Reply {
        let Some(h) = hash else {
            return router(self, user, action);
        };
        let n = self.dispatches.saturating_add(1);
        self.dispatches = n;
        self.active = true;
        let reply = router(self, user, action);
        self.active = false;
        record(&mut self.recorder, user, n, h, action);
        reply
    }"""
        )
        main_rec = (w_dir / "main.rs").read_text(encoding="utf-8").replace(
            'include!("types.rs");',
            'include!("types.rs");\n#[derive(Clone, Copy)] pub enum Ctx { Outer([u8; 32]), Nested, Inner([u8; 32]) }'
        ).replace(
            "    context: Option<[u8; 32]>,",
            "    context: Ctx,"
        ).replace(
            "    safe fn central(ex: &mut Exchange, user: &User, action: &Action) -> Reply;",
            "    safe fn central(ex: &mut Exchange, user: &User, action: &Action) -> Reply;\n    safe fn record(rec: &mut [u8; 0xb70], user: &User, n: u64, hash: &[u8; 32], action: &Action);"
        ).replace(
            "    pub fn wrapped(",
            "    fn wrapped("
        ).replace(
            "        self.dispatch(user, action, context.is_some())",
            "        self.dispatch(user, action, match &context { Ctx::Nested => None, Ctx::Outer(h) | Ctx::Inner(h) => Some(h) })"
        ).replace(
            "    black_box(Exchange::wrapped as *const ());\n",
            ""
        ).replace(
            "    let _ = black_box(ex.wrapped(&user, &action, black_box(true), black_box(Some(2)), black_box(None)));",
            "    let _ = black_box(ex.wrapped(&user, &action, black_box(true), black_box(Some(2)), black_box(Ctx::Nested)));"
        ).replace(
            "assert!(offset_of!(Exchange, usage) == 0x968);",
            "assert!(offset_of!(Exchange, recorder) == 0x7c0);\n    assert!(offset_of!(Exchange, usage) == 0x968 + 0xb70);"
        ).replace(
            "assert!(offset_of!(Exchange, settings) == 0x3858);",
            "assert!(offset_of!(Exchange, settings) == 0x3858 + 0xb70);"
        ).replace(
            "assert!(offset_of!(Exchange, alias_table) == 0x3ca0);",
            "assert!(offset_of!(Exchange, alias_table) == 0x3ca0 + 0xb70);"
        ).replace(
            "assert!(offset_of!(Exchange, checks) == 0x40c0);",
            "assert!(offset_of!(Exchange, checks) == 0x40c0 + 0xb70);"
        )
        (tp / "types.rs").write_text(types_rec, encoding="utf-8")
        (tp / "main.rs").write_text(main_rec, encoding="utf-8")
        subprocess.run([*w_args, "main.rs"], cwd=tmp, check=True)
        objs = [d.Object(p.read_bytes()) for p in tp.glob("probe.probe.*.rcgu.o")]
        (obj, sym), = [(o, f[0]) for o in objs for f in o.functions if f[0].startswith(wver.SYMBOL)]
        built["recording-wrapped-caller-55f4760"] = (obj.data[".text." + sym], list(obj.relocations(".text." + sym)), sym)

    # 5 & 6. timed & recording cvalidator [17]
    stk_src = (PACKETS / "RE-008-node115-staking-identity-batch-8/probe.rs").read_text(encoding="utf-8")
    stk_rec = stk_src.replace("c: [u8; 0xb19],", "c: [u8; 0xb19 + 0xb70],")
    for off_hex in ("0xb9a", "0xd88", "0x1060", "0x1090", "0x10e4"):
        stk_rec = stk_rec.replace(f"== {off_hex}", f"== {off_hex} + 0xb70")
    stk_rec = stk_rec.replace(
        "fn delegate(&mut self, user: &Address, validator: &Address, wei: u64) -> Result<(), UserError> {\n        black_box((self as *mut Self, user, validator, wei));",
        "fn delegate(&mut self, user: &Address, mut validator: Address, wei: u64, undelegate: bool) -> Result<(), UserError> {\n        black_box((self as *mut Self, user, &mut validator, wei, undelegate));"
    ).replace(
        "self.delegate(user, user, wei)",
        "self.delegate(user, *user, wei, false)"
    ).replace(
        "exchange.delegate(a, b, wei)",
        "exchange.delegate(a, *b, wei, true)"
    )
    for key, src in [("timed-cvalidator-560fa10", stk_src), ("recording-cvalidator-560ff80", stk_rec)]:
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            tp = Path(tmp)
            (tp / "probe.rs").write_text(src, encoding="utf-8")
            subprocess.run([
                "rustc", "+1.95.0", "--crate-type=cdylib", "--edition=2021", "--emit=obj", "--crate-name=probe",
                "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin",
                "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "-Awarnings", "probe.rs",
            ], cwd=tmp, check=True)
            objs = [d.Object(p.read_bytes()) for p in tp.glob("probe.probe.*.rcgu.o")]
            (obj, sym), = [(o, f[0]) for o in objs for f in o.functions if "validator_action" in f[0]]
            built[key] = (obj.data[".text." + sym], list(obj.relocations(".text." + sym)), sym)

    # 7 & 8. timed & recording usd_class_transfer [51]
    usd_base = (PACKETS / "RE-010-node115-text-amount-handler/send.rs").read_text(encoding="utf-8")
    for key, uoff in [("timed-usd-class-transfer-58c0ca0", 0x968), ("recording-usd-class-transfer-58c0f80", 0x968 + 0xb70)]:
        src = usd_base.replace(
            "#[derive(Clone, Copy, PartialEq, PartialOrd)]\n#[repr(u8)]\npub enum Class { A, B, C, D, E }\n#[repr(C)]\npub struct Account { head: [u64; 7], word: u32, class: Class }",
            "use dfl::{Account, Class};\n#[repr(C)]\npub struct Users([u8; 72]);\nimpl Users {\n    #[inline(never)]\n    pub fn get(&self, u: &User) -> Option<&Account> { b((self, u)); b(None) }\n}"
        ).replace(
            "pub struct State { p0: [u8; 0x7b8], first: bool, second: bool, p1: [u8; 0x4000] }",
            f"pub struct State {{ p0: [u8; 0x7b8], first: bool, second: bool, p1: [u8; {uoff} - 0x7ba], users: Users, p2: [u8; 0x4000] }}"
        )
        i1 = src.find("    #[inline(never)]\n    pub fn account")
        i2 = src.find("    #[inline(never)]\n    pub fn inner")
        src = (
            src[:i1]
            + "    #[inline]\n    pub fn account<'a>(s: &'a State, user: &User) -> &'a Account { s.users.get(user).unwrap_or(&*dfl::DEFAULT_ACCOUNT) }\n"
            + src[i2:]
        )
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            tp = Path(tmp)
            (tp / "dfl.rs").write_text(DFL_RS, encoding="utf-8")
            (tp / "send.rs").write_text(src, encoding="utf-8")
            rlib = tp / "libdfl.rlib"
            subprocess.run([
                "rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib", "--crate-name=dfl",
                "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=16",
                "-o", str(rlib), str(tp / "dfl.rs"),
            ], check=True)
            subprocess.run([
                "rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "--emit=obj", "--crate-name=probe",
                "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=16", "-Awarnings",
                "-L", f"dependency={deps_w}", "--extern", f"tikv_jemallocator={jem}",
                "--extern", f"dfl={rlib}", "send.rs",
            ], cwd=tmp, check=True)
            objs = [d.Object(p.read_bytes()) for p in tp.glob("probe.probe.*.rcgu.o")]
            (obj, sym), = [(o, f[0]) for o in objs for f in o.functions if "5probe4send" in f[0]]
            built[key] = (obj.data[".text." + sym], list(obj.relocations(".text." + sym)), sym)

    return built

def verify_record(spec, body, rels, sym, node):
    key, label, start, end, expected_rels = spec
    require(node.exact_fde(start) == (start, end), f"{key}: FDE")
    target = node.blob[node.offset(start):node.offset(start) + end - start]
    require(len(body) == len(target) == end - start, f"{key}: len {len(body)} != {end - start}")
    rels_sorted = sorted(rels, key=lambda r: r[0])
    require(len(rels_sorted) == len(expected_rels), f"{key}: reloc count {len(rels_sorted)} != {len(expected_rels)}")
    placed = bytearray(body)
    rec_rels = []
    for (p, k, s, a), (ep, ek, esub, dest) in zip(rels_sorted, expected_rels, strict=True):
        require(p == ep and k == ek and a == -4, f"{key}: reloc mismatch at {p:#x} vs {ep:#x}")
        require(esub in s, f"{key}: symbol {s!r} missing {esub!r}")
        require(body[p:p+4] == bytes(4), f"{key}: nonzero reloc slot at {p:#x}")
        struct.pack_into("<i", placed, p, dest - start - p - 4)
        rec_rels.append(dict(offset=p, width=4, kind=k, addend=a, symbol=s, target=hex(dest)))
    require(bytes(placed) == target, f"{key}: placed text mismatch")
    return dict(
        id=f"node115-fp-action-dispatch-{key}",
        label=label,
        start=start,
        end=end,
        length=end - start,
        symbol=sym,
        target_body_sha256=d.digest(target),
        source_body_sha256=d.digest(body),
        relocations=rec_rels,
    )

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    node = d.read_target(NODE.read_bytes())

    if args.rebuild or args.write:
        built = build_all()
        blob = bytearray()
        records = []
        for spec in SPECS:
            key = spec[0]
            body, rels, sym = built[key]
            rec = verify_record(spec, body, rels, sym, node)
            rec["offset"] = len(blob)
            rec["source_offset"] = len(blob)
            blob.extend(body)
            records.append(rec)
        hex_text = blob.hex() + "\n"
        out = dict(
            target_sha256="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
            component="action-dispatch",
            compiler="rustc 1.95.0",
            count=len(records),
            total_bytes=len(blob),
            total_relocations=sum(len(r["relocations"]) for r in records),
            rebuilt_sha256=d.digest(bytes(blob)),
            records=records,
        )
        if args.write:
            (HERE / "rebuilt.hex").write_text(hex_text, encoding="utf-8")
            (HERE / "records.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        else:
            require((HERE / "rebuilt.hex").read_text(encoding="utf-8") == hex_text, "rebuilt.hex drift")
            saved = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
            require(saved["rebuilt_sha256"] == out["rebuilt_sha256"], "records.json sha256 drift")
            require(len(saved["records"]) == len(records), "record count drift")
        print(f"REBUILD OK: {len(records)} FDEs, {len(blob)} B, {out['total_relocations']} explicit bound relocs, 0 non-reloc diffs")
    else:
        saved = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        blob = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding="utf-8").strip())
        require(d.digest(blob) == saved["rebuilt_sha256"], "rebuilt.hex sha256")
        require(len(saved["records"]) == len(SPECS), "spec count")
        for spec, rec in zip(SPECS, saved["records"], strict=True):
            body = blob[rec["offset"]:rec["offset"] + rec["length"]]
            rels = [(r["offset"], r["kind"], r["symbol"], r["addend"]) for r in rec["relocations"]]
            v = verify_record(spec, body, rels, rec["symbol"], node)
            require(v["target_body_sha256"] == rec["target_body_sha256"], "target sha256")
            require(v["source_body_sha256"] == rec["source_body_sha256"], "source sha256")
        print(f"STATIC OK: {len(SPECS)} FDEs, {len(blob)} B, {saved['total_relocations']} explicit bound relocs, 0 non-reloc diffs")

if __name__ == "__main__":
    main()
