#!/usr/bin/env python3
"""Offline static and Rust replay evidence for central action 90 in node #115.

Only the independently authored e2b_deploy root is compared. Shared types,
admission helpers, hashing, and opaque callees come from the pinned MIT
RE-010-node115-account-wrappers harness. Neither profile is a byte match.
"""
from __future__ import annotations

import argparse
import capstone
import copy
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

AW_DIR = ROOT / "research/work-items/RE-010-node115-account-wrappers"
EVM_DIR = ROOT / "research/work-items/RE-010-node115-evm-handlers"
START = 0x2C15B40
END = 0x2C16011
HANDLER = 0x283C2D0
ROUTER = 0x2BDA7C0
ROUTER_END = 0x2BDB225
ROUTER_CALL = 0x2BDB14B
JUMP_TABLE = 0x609F00
INDEX = 90
TAG = 0xE0
TAIL_OPTION = "-Cllvm-args=-tail-dup-placement-threshold=0"
PROFILES = {
    "baseline": {
        "option": None,
        "hex": "baseline.hex",
        "residual": [1080, 1081, 1082, 1083, 1084],
    },
    "tail-dup-0": {
        "option": TAIL_OPTION,
        "hex": "tail-dup-0.hex",
        "residual": [423, 424, 425, 426, 429, 430],
    },
}
# offset, relocation kind, target, identifying symbol marker, dynamic link
RELOCATION_SPECS = [
    (40, 4, 0x2A8AB70, "alias_override", None),
    (209, 4, 0x4717440, "4hash17h", None),
    (225, 4, 0x3ED25B0, "get_index_of", None),
    (387, 9, 0x64DFB50, "memcmp", "memcmp"),
    (515, 9, 0x64DFB50, "memcmp", "memcmp"),
    (657, 4, 0x243D590, "insert_key", None),
    (709, 4, 0x2C202B0, "check117h", None),
    (764, 4, 0x2C206B0, "check217h", None),
    (822, 4, HANDLER, "outcome_deploy", None),
    (1127, 4, 0x2443A40, "dying_next", None),
    (1163, 2, 0x6493B30, "anon.", "0x449ca9"),
    (1178, 9, 0x64DF620, "panic_bounds_check", "0x1680cbf"),
    (1194, 4, 0x2474630, "btree_drop", None),
    (1202, 9, 0x64DF4C0, "panic_in_cleanup", "0x1680cab"),
    (1215, 4, 0x2474630, "btree_drop", None),
    (1223, 4, 0x63F0A50, "_Unwind_Resume", None),
    (1229, 9, 0x64DF4C0, "panic_in_cleanup", "0x1680cab"),
]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_aw():
    return load_module("central_outcome_aw", AW_DIR / "verify.py")


def ensure_deps() -> Path:
    """Build the locked harness dependencies offline, or reuse their cache."""
    evm = load_module("central_outcome_evm", EVM_DIR / "verify.py")
    target = ROOT / "work" / EVM_DIR.name / "target"
    subprocess.run(
        evm.CARGO,
        cwd=evm.BASE,
        check=True,
        env=dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS="2"),
    )
    return target


def make_source() -> str:
    """Replace exactly the old deploy root with this packet's authored Rust."""
    original = (AW_DIR / "main.rs").read_text(encoding="utf-8")
    authored = (HERE / "outcome_deploy.rs").read_text(encoding="utf-8").rstrip() + "\n"
    begin_marker = "#[inline(never)]\npub fn e2b_deploy"
    end_marker = "\n#[inline(never)]\nfn reserve"
    begin = original.index(begin_marker)
    end = original.index(end_marker, begin)
    replaced = original[:begin] + authored + original[end:]
    require(authored in replaced, "authored root was not inserted")
    require(replaced.count("pub fn e2b_deploy") == 1, "deploy root count")
    return replaced


def compile_profile(aw, target: Path, profile: str, run_rust_tests: bool = False):
    option = PROFILES[profile]["option"]
    original_run = aw.subprocess.run

    def run(cmd, **kwargs):
        if option is not None and "--emit=obj" in cmd and "main.rs" in cmd:
            at = cmd.index("--emit=obj")
            cmd = cmd[:at] + [option] + cmd[at:]
        return original_run(cmd, **kwargs)

    aw.subprocess.run = run
    original_here = aw.HERE
    try:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            injection = directory / "authored-root"
            injection.mkdir()
            (injection / "main.rs").write_text(make_source(), encoding="utf-8")
            # aw.build still pins and copies the shared other.rs and locked
            # dependencies; only its comparison-root source directory changes.
            aw.HERE = injection
            try:
                roots = aw.build(directory, target, test=run_rust_tests)
            finally:
                aw.HERE = original_here
            if run_rust_tests:
                original_run(
                    ["./vectors", "central_outcome_deploy_tests::"],
                    cwd=directory,
                    check=True,
                )
            return roots["deploy"]
    finally:
        aw.HERE = original_here
        aw.subprocess.run = original_run


def dynamic_links(aw, img: X.Image) -> dict[int, str]:
    strings = aw.ad.part(img.blob, img.named[".dynstr"])
    symbols = list(struct.iter_unpack("<IBBHQQ", aw.ad.part(img.blob, img.named[".dynsym"])))
    return {
        va: hex(add) if info == 8 else aw.ad.string(strings, symbols[info >> 32][0])
        for va, info, add in struct.iter_unpack(
            "<QQq", aw.ad.part(img.blob, img.named[".rela.dyn"])
        )
    }


def signed_target(start: int, body: bytes, offset: int) -> int:
    return start + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def bind_relocations(aw, img: X.Image, fields, target: bytes) -> list[dict]:
    require(len(fields) == len(RELOCATION_SPECS), "relocation count")
    links = dynamic_links(aw, img)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    operations = list(md.disasm(target, START))
    bound = []
    for field, spec in zip(fields, RELOCATION_SPECS, strict=True):
        offset, kind, addend, symbol = field
        expected_offset, expected_kind, destination, marker, linked = spec
        require(offset == expected_offset, f"relocation offset {offset} != {expected_offset}")
        require(kind == expected_kind, f"relocation kind at {offset}")
        require(addend == -4, f"relocation addend at {offset}")
        marker_ok = (
            "BTreeMap" in symbol and "drop" in symbol
            if marker == "btree_drop"
            else marker in symbol
        )
        require(marker_ok, f"relocation symbol at {offset}: {symbol}")
        require(signed_target(START, target, offset) == destination,
                f"relocation destination at {offset}")
        matching = [op for op in operations if op.address + op.size == START + offset + 4]
        require(len(matching) == 1, f"relocation instruction at {offset}")
        op = matching[0]
        require(op.mnemonic == ("lea" if kind == 2 else "call"),
                f"relocation opcode at {offset}: {op.mnemonic}")
        require(links.get(destination) == linked, f"dynamic link at {offset}")
        row = {
            "offset": offset,
            "width": 4,
            "kind": kind,
            "addend": addend,
            "symbol": symbol,
            "destination": hex(destination),
            "linked": linked,
        }
        bound.append(row)
    return bound


def static_observations(img: X.Image) -> tuple[dict, str]:
    require(img.exact_fde(START) == (START, END), "central action-90 FDE extent")
    require(img.exact_fde(ROUTER) == (ROUTER, ROUTER_END), "central router FDE extent")
    require(img.exact_fde(HANDLER)[0] == HANDLER, "outcome handler is not an FDE start")
    target = bytes(img.blob[img.offset(START):img.offset(END)])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    operations = list(md.disasm(target, START))
    require(operations[-1].address + operations[-1].size == END, "partial wrapper decode")
    by_offset = {op.address - START: op for op in operations}
    expected = {
        605: "mov word ptr [rbx + 0x10], 0x120",
        611: "mov byte ptr [rbx], 0xf",
        637: "mov qword ptr [rsp + 0x20], 5",
        646: "lea rdi, [rsp + 0x50]",
        651: "lea rsi, [rsp + 0x20]",
        656: "call 0x243d590",
        713: "cmp word ptr [rsp + 0x50], 0x1a2",
        763: "call 0x2c206b0",
        768: "cmp word ptr [rsp + 0x50], 0x1a2",
        781: "mov eax, dword ptr [r12 + 0x10]",
        790: "movdqu xmm0, xmmword ptr [r12]",
        796: "movdqa xmmword ptr [rsp + 0x50], xmm0",
        802: "lea rdx, [rsp + 0x50]",
        807: "mov rdi, rbx",
        810: "mov rsi, qword ptr [rsp + 0xe8]",
        818: "mov rcx, r14",
        821: "call 0x283c2d0",
        1080: "jmp 0x2c15da3",
    }
    anchors = []
    for offset, description in expected.items():
        require(offset in by_offset, f"missing static anchor {offset}")
        op = by_offset[offset]
        actual = op.mnemonic + (" " + op.op_str if op.op_str else "")
        require(actual == description, f"static anchor {offset}: {actual}")
        anchors.append({
            "offset": offset,
            "va": hex(op.address),
            "bytes": op.bytes.hex(),
            "instruction": actual,
        })
    relative = struct.unpack("<i", bytes(img.blob[img.offset(JUMP_TABLE + INDEX * 4):
                                                       img.offset(JUMP_TABLE + INDEX * 4) + 4]))[0]
    table_target = JUMP_TABLE + relative
    require(table_target == 0x2BDB13B, "action-90 jump-table destination")
    require(bytes(img.blob[img.offset(ROUTER_CALL):img.offset(ROUTER_CALL) + 5]).hex()
            == "e8f0a90300", "central router direct call")
    lines = ["va\toffset\tbytes\tinstruction"]
    for op in operations:
        description = op.mnemonic + (" " + op.op_str if op.op_str else "")
        lines.append(f"{op.address:#x}\t{op.address - START}\t{op.bytes.hex()}\t{description}")
    observed = {
        "action_index": INDEX,
        "action_tag": hex(TAG),
        "wrapper_fde": {"start": hex(START), "end": hex(END), "size": END - START},
        "handler_fde_start": hex(HANDLER),
        "central_router_fde": {"start": hex(ROUTER), "end": hex(ROUTER_END)},
        "jump_table": {
            "base": hex(JUMP_TABLE),
            "entry": hex(JUMP_TABLE + INDEX * 4),
            "relative": hex(relative),
            "destination": hex(table_target),
            "direct_call": hex(ROUTER_CALL),
        },
        "outcome_key_discriminant": 5,
        "handler_operands": {
            "rdi": "hidden ActionResultWrap return pointer",
            "rsi": "original action pointer",
            "rdx": "pointer to the copied original User",
            "rcx": "Exchange pointer",
        },
        "anchors": anchors,
    }
    return observed, "\n".join(lines) + "\n"


def validate_profile(aw, img: X.Image, profile: str, symbol: str, body: bytes, fields,
                     expected_record: dict | None = None, target: bytes | None = None) -> dict:
    if target is None:
        target = bytes(img.blob[img.offset(START):img.offset(END)])
    require(len(body) == len(target) == END - START, f"{profile} body length")
    relocations = bind_relocations(aw, img, fields, target)
    comparison = aw.ad.compare(body, target, relocations)
    require(comparison["non_relocation_difference_offsets"] == PROFILES[profile]["residual"],
            f"{profile} residual changed: {comparison['non_relocation_difference_offsets']}")
    require(not comparison["relocation_qualified"], f"{profile} unexpectedly qualified")
    record = {
        "profile": profile,
        "llvm_option": PROFILES[profile]["option"],
        "symbol": symbol,
        "start": START,
        "end": END,
        "length": len(body),
        "sink": hex(HANDLER),
        "source_body_sha256": sha256(body),
        "target_body_sha256": sha256(target),
        "relocations": relocations,
        "comparison": comparison,
        "registered": False,
    }
    if expected_record is not None:
        require(record == expected_record, f"{profile} record differs")
    return record


def build_all(img: X.Image, target: Path | None = None, run_rust_tests: bool = True):
    aw = load_aw()
    if target is None:
        target = ensure_deps()
    observed, disassembly = static_observations(img)
    records = []
    bodies = {}
    for profile in PROFILES:
        symbol, body, fields = compile_profile(
            aw, target, profile, run_rust_tests=run_rust_tests and profile == "baseline"
        )
        records.append(validate_profile(aw, img, profile, symbol, body, fields))
        bodies[profile] = body
    document = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "action-dispatch",
        "target_sha256": X.SHA256,
        "rustc": subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
        "base_flags": ["-O", "--edition=2021", "-Coverflow-checks=yes",
                       "-Ccodegen-units=16", "-Clto=thin"],
        "registered": False,
        "result": "negative: neither profile is relocation-qualified",
        "static": observed,
        "rust_tests": [
            "empty_admission_state_reaches_handler_result",
            "original_user_prior_key_is_a_boundary_error",
            "effective_user_prior_key_is_a_boundary_error",
        ],
        "profiles": records,
    }
    return bodies, document, disassembly


def verify_report(archived: bytes, fresh: dict) -> None:
    """Only the paired IndexMap hash and Location can share a new module suffix."""
    reference, checked = json.loads(archived), copy.deepcopy(fresh)
    old, new, stable = [], [], set()
    for before, after in zip(reference["profiles"], checked["profiles"], strict=True):
        for prior, actual in zip(before["relocations"], after["relocations"], strict=True):
            name, sep, module = actual["symbol"].rpartition(".llvm.")
            if prior["offset"] not in (209, 1163):
                if sep:
                    stable.add(module)
                continue
            stem, marker, archived_module = prior["symbol"].rpartition(".llvm.")
            require(marker and sep and name == stem, "changed IndexMap relocation symbol")
            for number in (module, archived_module):
                require(re.fullmatch(r"0|[1-9][0-9]{0,19}", number) and int(number) < 1 << 64,
                        "invalid LLVM module suffix")
            old.append(archived_module)
            new.append(module)
            actual["symbol"] = prior["symbol"]
    require(len(new) == 4 and len(set(old)) == len(set(new)) == 1, "split IndexMap module")
    require(not stable.intersection(old + new), "colliding LLVM module suffix")
    require((json.dumps(checked, indent=2) + "\n").encode() == archived, "records.json drift")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--deps", type=Path)
    args = parser.parse_args()
    img = X.load_image()
    bodies, document, disassembly = build_all(img, args.deps)
    outputs = {
        "records.json": json.dumps(document, indent=2) + "\n",
        "disassembly.tsv": disassembly,
        "baseline.hex": bodies["baseline"].hex() + "\n",
        "tail-dup-0.hex": bodies["tail-dup-0"].hex() + "\n",
    }
    summary = []
    for row in document["profiles"]:
        comp = row["comparison"]
        summary.append(
            f"{row['profile']}: {row['length']} B, "
            f"nonrel={comp['equal_non_relocation_bytes']}/{comp['non_relocation_bytes']}, "
            f"relocations={len(row['relocations'])}/17, "
            f"raw_equal={comp['raw_equal_bytes']}, residual="
            f"{comp['non_relocation_difference_offsets']}"
        )
    summary.append("Rust boundary tests: 3 passed; target node was not executed")
    outputs["offline.log"] = document["rustc"] + "\n" + "\n".join(summary) + "\n"
    for name, text in outputs.items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        elif name == "records.json":
            verify_report(path.read_bytes(), document)
        else:
            require(path.is_file() and path.read_text(encoding="utf-8") == text, f"{name} drift")
    if args.write:
        names = ["README.md", "outcome_deploy.rs", "verify.py", *outputs]
        (HERE / "MANIFEST.sha256").write_text("".join(
            f"{sha256((HERE / name).read_bytes())}  {name}\n" for name in names
        ), encoding="utf-8")
    for line in summary:
        print(line)


if __name__ == "__main__":
    main()
