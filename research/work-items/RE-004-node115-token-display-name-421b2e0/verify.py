#!/usr/bin/env python3
"""RE-004 (#3908): node #115 FDE 0x421b2e0..0x421b42b (331 B) static binary
witness and independent rustc 1.95.0 clean-room comparison.

Static ELF analysis only: the captured node #115 binary is never executed.
Honest claim status: exact 331/331 B extent match, 270/331 raw-equal bytes,
and 100% instruction/register/frame/relocation-slot parity with a documented
2-block cold-tail transposition residual (unwrap_failed 13 B vs saturating_mul
overflow 12 B). Does NOT claim relocation_qualified == True or register a
window in research/byte-windows.json.
"""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / "artifacts/node/115/hl-node").is_file() and (p / "tools/byte_progress.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_VA = 0x421B2E0
TARGET_END = 0x421B42B
TARGET_SIZE = TARGET_END - TARGET_VA  # 331 B
GOT_SLOT_SELF = 0x64E5050
EXPECTED_GOT_CALLERS = 61
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_elf_tables(data: bytes):
    secs = {s["name"]: s for s in sections(data)}
    # Parse .rela.dyn (R_X86_64_RELATIVE=8 and dynsym entries)
    rela = secs[".rela.dyn"]
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    dynstr_bytes = data[dynstr["offset"]:dynstr["offset"] + dynstr["size"]]

    def sym_name(sym_idx: int) -> str:
        off = dynsym["offset"] + sym_idx * 24
        st_name = struct.unpack_from("<I", data, off)[0]
        end = dynstr_bytes.index(b"\x00", st_name)
        return dynstr_bytes[st_name:end].decode("utf-8", "replace")

    rel_map = {}
    sym_map = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, off)
        rtype = r_info & 0xFFFFFFFF
        rsym = r_info >> 32
        if rtype == 8:
            rel_map[r_off] = r_add
        elif rsym:
            sym_map[r_off] = sym_name(rsym)
    return secs, rel_map, sym_map


def read_va(data: bytes, sec: dict, va: int, size: int) -> bytes:
    if size < 0 or not sec["address"] <= va or va + size > sec["address"] + sec["size"]:
        raise ValueError('read outside section')
    off = sec["offset"] + (va - sec["address"])
    return data[off:off + size]


# The psABI kinds with a 4-byte field: PC32, GOT32, PLT32, GOTPCREL, 32, 32S,
# TLSGD, TLSLD, DTPOFF32, GOTTPOFF, TPOFF32, GOTPCRELX and REX_GOTPCRELX.
FOUR_BYTE_KINDS = (2, 3, 4, 9, 10, 11, 19, 20, 21, 22, 23, 41, 42)


def parse_obj_funcs(obj_path: Path):
    data = obj_path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return []
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", data, 58)
    shdrs = []
    for i in range(e_shnum):
        sh = struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        shdrs.append({
            "idx": i, "type": sh[1], "flags": sh[2], "offset": sh[4],
            "size": sh[5], "link": sh[6], "info": sh[7],
        })
    symtab = next((s for s in shdrs if s["type"] == 2), None)
    if not symtab:
        return []
    symstr = data[shdrs[symtab["link"]]["offset"]:shdrs[symtab["link"]]["offset"] + shdrs[symtab["link"]]["size"]]
    sym_rows = {}
    for i in range(symtab["size"] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", data, symtab["offset"] + i * 24
        )
        nm = symstr[st_name:symstr.index(b"\x00", st_name)].decode("utf-8", "replace") if st_name < len(symstr) else ""
        sym_rows[i] = (nm, st_info & 0xF, st_shndx, st_value, st_size)
    relas = {}
    for s in shdrs:
        if s["type"] == 4:
            rows = []
            for j in range(s["size"] // 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, s["offset"] + j * 24)
                rows.append({"offset": r_off, "kind": r_info & 0xFFFFFFFF, "addend": r_add})
            relas[s["info"]] = rows
    funcs = []
    for _, (nm, stype, shndx, val, sz) in sym_rows.items():
        if stype != 2 or sz == 0 or shndx >= len(shdrs):
            continue
        sec = shdrs[shndx]
        if not (sec["flags"] & 4):
            continue
        body = data[sec["offset"] + val:sec["offset"] + val + sz]
        for r in relas.get(shndx, []):
            if val <= r["offset"] < val + sz and r["kind"] not in FOUR_BYTE_KINDS:
                raise ValueError(f"{nm}: relocation kind {r['kind']} has no 4-byte field")
        frelas = sorted(
            [
                {"offset": r["offset"] - val, "kind": r["kind"], "addend": r["addend"], "width": 4}
                for r in relas.get(shndx, [])
                if val <= r["offset"] < val + sz
            ],
            key=lambda x: x["offset"],
        )
        funcs.append({"obj": obj_path.name, "symbol": nm, "size": sz, "body": body, "relocations": frelas})
    return funcs


def check_target_witnesses(data: bytes, secs: dict, rel_map: dict, sym_map: dict, tb: bytes):
    """Verify exact binary instruction/data/relocation/caller witnesses in node #115."""
    ro = secs[".rodata"]
    dr = secs[".data.rel.ro"]
    text = secs[".text"]

    # 1. Exact instruction byte anchors inside 0x421b2e0..0x421b42b
    anchors = [
        (0x014, bytes.fromhex("488d7248"), "lea rsi, [rdx + 0x48] (&SpotMeta.outcome_tracker)"),
        (0x026, bytes.fromhex("0fb64c24104883f9017754"), "movzx ecx,[rsp+0x10]; cmp rcx,1; ja +0x54"),
        (0x031, bytes.fromhex("b80a00000048f7642408"), "mov eax,10; mul qword [rsp+8]"),
        (0x041, bytes.fromhex("4801c848c7c1ffffffff480f43c8480f43c8"), "add rax,rcx; mov rcx,-1; 2x cmovae rcx,rax"),
        (0x085, bytes.fromhex("4d85f674464d3b7728"), "test r14,r14; je USDC; cmp r14,[r15+0x28]"),
        (0x094, bytes.fromhex("498b47204969ce580100004c8b740840"), "token_infos.ptr; stride 0x158; name.len (+0x40)"),
        (0x0e9, bytes.fromhex("c70055534443"), "mov dword ptr [rax], 0x43445355 ('USDC')"),
        (0x0fa, bytes.fromhex("4c89334c897b084c897310"), "shared String sret store (cap, ptr, len)"),
    ]
    for off, want, desc in anchors:
        if tb[off:off + len(want)] != want:
            raise ValueError(f"Instruction witness mismatch at +0x{off:03x} ({desc})")

    # 2. Verify all 11 external RIP-relative operands
    def rip_target(instr_off: int, instr_len: int, disp_off: int) -> int:
        disp = struct.unpack_from("<i", tb, disp_off)[0]
        return TARGET_VA + instr_off + instr_len + disp

    ext_checks = []
    # +0x020: call [GOT 0x64e5a60] -> 0x3c087b0 (outcome_of_token)
    got_outcome = rip_target(0x020, 6, 0x022)
    if got_outcome != 0x64E5A60 or rel_map.get(got_outcome) != 0x3C087B0:
        raise ValueError(f"Outcome lookup GOT mismatch: {hex(got_outcome)} -> {rel_map.get(got_outcome)}")
    ext_checks.append({"offset": 0x022, "kind": "GOT", "slot": hex(got_outcome), "target": "0x3c087b0", "role": "outcome_of_token"})

    # +0x05f: mov rax, [GOT 0x64df6c8] -> 0x1689420 (core::fmt::num::Display::fmt for u64)
    got_fmt_u64 = rip_target(0x05F, 7, 0x062)
    if rel_map.get(got_fmt_u64) != 0x1689420:
        raise ValueError(f"u64 Display::fmt GOT mismatch: {hex(got_fmt_u64)}")
    ext_checks.append({"offset": 0x062, "kind": "GOT", "slot": hex(got_fmt_u64), "target": "0x1689420", "role": "core::fmt::num::Display::fmt(u64)"})

    # +0x06b: lea rsi, [RODATA 0x430b45] == b"\x01+\xc0\x00" (format!("+{}"))
    ro_fmt = rip_target(0x06B, 7, 0x06E)
    fmt_bytes = read_va(data, ro, ro_fmt, 4)
    if ro_fmt != 0x430B45 or fmt_bytes != b"\x01+\xc0\x00":
        raise ValueError(f"Format template mismatch at {hex(ro_fmt)}: {fmt_bytes.hex()}")
    ext_checks.append({"offset": 0x06E, "kind": "RODATA", "slot": hex(ro_fmt), "target": fmt_bytes.hex(), "role": "format!('+{idx}') template"})

    # +0x07a: call [GOT] -> 0x141e3a0 (alloc::fmt::format::format_inner)
    got_fmt_inner = rip_target(0x07A, 6, 0x07C)
    if rel_map.get(got_fmt_inner) != 0x141E3A0:
        raise ValueError(f"format_inner GOT mismatch: {hex(got_fmt_inner)}")
    ext_checks.append({"offset": 0x07C, "kind": "GOT", "slot": hex(got_fmt_inner), "target": "0x141e3a0", "role": "alloc::fmt::format::format_inner"})

    # +0x0b1 & +0x0db: call [GOT] -> 0x6355830 (_rjem_malloc)
    for off, role in ((0x0B1, "_rjem_malloc(name.len)"), (0x0DB, "_rjem_malloc(4)")):
        slot = rip_target(off, 6, off + 2)
        if rel_map.get(slot) != 0x6355830:
            raise ValueError(f"_rjem_malloc GOT mismatch at +0x{off:03x}")
        ext_checks.append({"offset": off + 2, "kind": "GOT", "slot": hex(slot), "target": "0x6355830", "role": role})

    # +0x0c8: call [GOT] -> dynsym memcpy
    got_memcpy = rip_target(0x0C8, 6, 0x0CA)
    if sym_map.get(got_memcpy) != "memcpy":
        raise ValueError(f"memcpy GOT mismatch: {sym_map.get(got_memcpy)}")
    ext_checks.append({"offset": 0x0CA, "kind": "DYNSYM", "slot": hex(got_memcpy), "target": "memcpy", "role": "libc memcpy"})

    # +0x114: lea rdi, [DRR Location] -> "l1/src/spot_meta.rs":119:33
    loc_va = rip_target(0x114, 7, 0x117)
    str_ptr = rel_map.get(loc_va)
    ln, line, col = struct.unpack_from("<QII", read_va(data, dr, loc_va + 8, 16), 0)
    loc_str = read_va(data, ro, str_ptr, ln).decode("utf-8") if str_ptr else ""
    if (loc_str, line, col) != ("l1/src/spot_meta.rs", 119, 33):
        raise ValueError(f"Panic Location mismatch: {(loc_str, line, col)}")
    ext_checks.append({"offset": 0x117, "kind": "LOCATION", "slot": hex(loc_va), "target": f"{loc_str}:{line}:{col}", "role": "Option::unwrap panic location"})

    # +0x11b: call [GOT] -> 0x1680c10 (core::option::unwrap_failed)
    got_unwrap = rip_target(0x11B, 6, 0x11D)
    if rel_map.get(got_unwrap) != 0x1680C10:
        raise ValueError(f"unwrap_failed GOT mismatch: {hex(got_unwrap)}")
    ext_checks.append({"offset": 0x11D, "kind": "GOT", "slot": hex(got_unwrap), "target": "0x1680c10", "role": "core::option::unwrap_failed"})

    # +0x135 & +0x145: call [GOT] -> 0x141e264 (alloc::raw_vec::handle_error)
    for off, role in ((0x135, "handle_error(name.len)"), (0x145, "handle_error(4)")):
        slot = rip_target(off, 6, off + 2)
        if rel_map.get(slot) != 0x141E264:
            raise ValueError(f"handle_error GOT mismatch at +0x{off:03x}")
        ext_checks.append({"offset": off + 2, "kind": "GOT", "slot": hex(slot), "target": "0x141e264", "role": role})

    # 3. Self GOT slot 0x64e5050 -> 0x421b2e0 and exact caller census across .text
    if rel_map.get(GOT_SLOT_SELF) != TARGET_VA:
        raise ValueError(f"Self GOT slot {hex(GOT_SLOT_SELF)} does not point to {hex(TARGET_VA)}")
    text_bytes = data[text["offset"]:text["offset"] + text["size"]]
    text_va = text["address"]
    callers = []
    for pat in (b"\xff\x15", b"\xff\x25"):
        pos = 0
        while True:
            idx = text_bytes.find(pat, pos)
            if idx == -1:
                break
            if idx + 6 <= len(text_bytes):
                disp = struct.unpack_from("<i", text_bytes, idx + 2)[0]
                if text_va + idx + 6 + disp == GOT_SLOT_SELF:
                    callers.append(text_va + idx)
            pos = idx + 1
    callers.sort()
    if len(callers) != EXPECTED_GOT_CALLERS:
        raise ValueError(f"Expected {EXPECTED_GOT_CALLERS} GOT callers, found {len(callers)}")
    return ext_checks, callers


def verify_cold_tail_transposition(sb: bytes, tb: bytes, rels: list):
    """Check raw comparison + verify that EVERY non-relocation diff is solely
    the 2-block cold-tail transposition (unwrap_failed 13 B vs mul-ovf 12 B)."""
    res = compare(sb, tb, rels)
    # Hot body +0x000..+0x114: only +0x03d (jo target) and +0x090 (jae target) differ
    hot_diffs = [o for o in res["non_relocation_difference_offsets"] if o < 0x114]
    if hot_diffs != [0x03D, 0x090]:
        raise ValueError(f"Unexpected hot-body differences outside cold-tail branch targets: {hot_diffs}")
    # Verify exact block-by-block equality when the two cold blocks are aligned:
    # Target: [0x114..0x121) unwrap_failed (13 B), [0x121..0x12d) mul_ovf (12 B)
    # Source: [0x114..0x120) mul_ovf (12 B),       [0x120..0x12d) unwrap_failed (13 B)
    tgt_unwrap, tgt_mulovf = tb[0x114:0x121], tb[0x121:0x12D]
    src_mulovf, src_unwrap = sb[0x114:0x120], sb[0x120:0x12D]
    # mul_ovf: 48 c7 c0 ff ff ff ff e9 <rel32> -> both target +0x041
    if tgt_mulovf[:8] != b"\x48\xc7\xc0\xff\xff\xff\xff\xe9" or src_mulovf[:8] != b"\x48\xc7\xc0\xff\xff\xff\xff\xe9":
        raise ValueError("mul_ovf cold block opcode mismatch")
    tgt_mul_dst = 0x121 + 12 + struct.unpack_from("<i", tgt_mulovf, 8)[0]
    src_mul_dst = 0x114 + 12 + struct.unpack_from("<i", src_mulovf, 8)[0]
    if tgt_mul_dst != 0x041 or src_mul_dst != 0x041:
        raise ValueError(f"mul_ovf jump destination mismatch: tgt={hex(tgt_mul_dst)} src={hex(src_mul_dst)}")
    # unwrap_failed: 48 8d 3d <rel32> ff 15 <rel32> (opcodes identical, only 2 relocation fields)
    if (tgt_unwrap[:3], tgt_unwrap[7:9]) != (b"\x48\x8d\x3d", b"\xff\x15"):
        raise ValueError("target unwrap_failed opcode mismatch")
    if (src_unwrap[:3], src_unwrap[7:9]) != (b"\x48\x8d\x3d", b"\xff\x15"):
        raise ValueError("source unwrap_failed opcode mismatch")
    # Branch targets +0x03b (jo) and +0x08e (jae) must point to each image's own cold block
    if 0x03B + 6 + struct.unpack_from("<i", tb, 0x03D)[0] != 0x121:
        raise ValueError("target jo destination mismatch")
    if 0x03B + 6 + struct.unpack_from("<i", sb, 0x03D)[0] != 0x114:
        raise ValueError("source jo destination mismatch")
    if 0x08E + 6 + struct.unpack_from("<i", tb, 0x090)[0] != 0x114:
        raise ValueError("target jae destination mismatch")
    if 0x08E + 6 + struct.unpack_from("<i", sb, 0x090)[0] != 0x120:
        raise ValueError("source jae destination mismatch")
    # Tail +0x12d..+0x14b (handle_error blocks): 0 non-relocation diffs!
    tail_diffs = [o for o in res["non_relocation_difference_offsets"] if o >= 0x12D]
    if tail_diffs:
        raise ValueError(f"Unexpected diffs in handle_error tail: {tail_diffs}")
    return res


def generate(deps_dir: Path):
    data = (ROOT / TARGET_REL).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError("Target SHA-256 mismatch")
    secs, rel_map, sym_map = parse_elf_tables(data)
    _, fdes, _ = fde_extents(data)
    fde = next(f for f in fdes if f["start"] == TARGET_VA)
    if fde["end"] != TARGET_END or fde["lsda"] is not None:
        raise ValueError(f"Unexpected FDE record: {fde}")
    tb = read_va(data, secs[".text"], TARGET_VA, TARGET_SIZE)
    ext_checks, callers = check_target_witnesses(data, secs, rel_map, sym_map, tb)

    funcs = []
    for obj in sorted(deps_dir.glob("hl_assets_tokdisp_bin-*.o")):
        funcs.extend(parse_obj_funcs(obj))
    cands = [f for f in funcs if "token_display_name_421b2e0" in f["symbol"] and "hl_assets_tokdisp_l1" in f["symbol"]]
    if len(cands) != 1 or cands[0]["size"] != TARGET_SIZE:
        raise ValueError(f"Expected 1 compiled 331 B function, got {[(f['symbol'], f['size']) for f in cands]}")
    fn = cands[0]
    res = verify_cold_tail_transposition(fn["body"], tb, fn["relocations"])

    (HERE / "body.bin").write_bytes(fn["body"])
    doc = {
        "schema_version": 1,
        "work_item": HERE.name,
        "issue": 3908,
        "component": "assets",
        "claim_status": "static-witness-and-compiled-comparison-with-documented-cold-tail-transposition",
        "relocation_qualified": False,
        "registered_in_byte_windows": False,
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": len(data),
            "va_start": hex(TARGET_VA),
            "va_end": hex(TARGET_END),
            "bytes": TARGET_SIZE,
            "fde_index": fde["index"],
            "cie_va": hex(fde["cie"]),
            "lsda": fde["lsda"],
            "body_sha256": sha(tb),
            "got_slot": hex(GOT_SLOT_SELF),
            "got_caller_count": len(callers),
            "got_callers_sample": [hex(c) for c in callers[:15]],
        },
        "compiled": {
            "toolchain": TOOLCHAIN,
            "profile": "opt-level=3, overflow-checks=true, lto=thin, hl_assets_tokdisp_l1 codegen-units=256, tikv-jemallocator=0.6.0",
            "symbol": fn["symbol"],
            "bytes": fn["size"],
            "body_bin_sha256": sha(fn["body"]),
            "relocations": fn["relocations"],
        },
        "comparison": {
            "bytes": res["bytes"],
            "raw_equal_bytes": res["raw_equal_bytes"],
            "relocation_bytes": res["relocation_bytes"],
            "non_relocation_bytes": res["non_relocation_bytes"],
            "equal_non_relocation_bytes": res["equal_non_relocation_bytes"],
            "relocation_qualified": res["relocation_qualified"],
            "non_relocation_difference_offsets": res["non_relocation_difference_offsets"],
            "residual_explanation": (
                "All 73 instructions, registers, stack frame (sub rsp,0x28), and 11 relocation slots match; "
                "the only residual is the transposition of two cold blocks at +0x114..+0x12d "
                "(target: unwrap_failed 13 B then mul-overflow 12 B; rebuild: mul-overflow 12 B then unwrap_failed 13 B) "
                "and the corresponding 1-byte jump displacements at +0x03d (jo) and +0x090 (jae)."
            ),
        },
        "external_witnesses": ext_checks,
    }
    (HERE / "evidence.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(
        f"Generated {HERE.name}: {res['bytes']} B exact extent, "
        f"{res['raw_equal_bytes']}/{res['bytes']} raw-equal, "
        f"{len(ext_checks)}/11 external targets, {len(callers)} GOT callers"
    )


def verify(rebuild: bool = False, controls: bool = False, quiet: bool = False):
    doc = json.loads((HERE / "evidence.json").read_text(encoding="utf-8"))
    sb = (HERE / "body.bin").read_bytes()
    if doc["target"]["sha256"] != TARGET_SHA256:
        raise ValueError("Document target SHA-256 mismatch")
    if doc["relocation_qualified"] is not False or doc["registered_in_byte_windows"] is not False:
        raise ValueError("Honest claim guard failed: packet must not claim relocation_qualified")
    if sha(sb) != doc["compiled"]["body_bin_sha256"] or len(sb) != TARGET_SIZE:
        raise ValueError("body.bin digest/size mismatch")

    data = (ROOT / TARGET_REL).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError("Target binary SHA-256 mismatch")
    secs, rel_map, sym_map = parse_elf_tables(data)
    _, fdes, _ = fde_extents(data)
    fde = next(f for f in fdes if f["start"] == TARGET_VA)
    if fde["end"] != TARGET_END or fde["lsda"] is not None:
        raise ValueError("FDE extent/LSDA mismatch")
    if fde["cie"] != 0xCA6ED8 or doc["target"]["cie_va"] != hex(fde["cie"]):
        raise ValueError("FDE CIE mismatch")
    if fde["index"] != 75798 or doc["target"]["fde_index"] != fde["index"]:
        raise ValueError("Unwind index mismatch")
    tb = read_va(data, secs[".text"], TARGET_VA, TARGET_SIZE)
    if sha(tb) != doc["target"]["body_sha256"]:
        raise ValueError("Target body SHA-256 mismatch")

    ext_checks, callers = check_target_witnesses(data, secs, rel_map, sym_map, tb)
    if len(ext_checks) != 11 or len(callers) != EXPECTED_GOT_CALLERS:
        raise ValueError("External witness or caller count mismatch")
    res = verify_cold_tail_transposition(sb, tb, doc["compiled"]["relocations"])
    if res["raw_equal_bytes"] != doc["comparison"]["raw_equal_bytes"]:
        raise ValueError("Comparison raw_equal_bytes drift")

    if rebuild:
        with tempfile.TemporaryDirectory(prefix="re004-tokdisp-rebuild-") as td:
            env = os.environ.copy()
            env["CARGO_TARGET_DIR"] = td
            env["CARGO_BUILD_JOBS"] = "2"
            env["RUSTFLAGS"] = "-C save-temps"
            subprocess.run(
                [
                    "cargo", "+1.95.0", "build", "--release",
                    "--target", "x86_64-unknown-linux-gnu", "--offline", "--locked",
                    "--manifest-path", str(HERE / "harness/Cargo.toml"),
                ],
                check=True,
                env=env,
            )
            deps_dir = Path(td) / "x86_64-unknown-linux-gnu/release/deps"
            funcs = []
            for obj in sorted(deps_dir.glob("hl_assets_tokdisp_bin-*.o")):
                funcs.extend(parse_obj_funcs(obj))
            rebuilt = [f for f in funcs if sha(f["body"]) == sha(sb)]
            if not rebuilt:
                raise ValueError("Offline rustc 1.95.0 rebuild did not reproduce body.bin")

    rejected = []
    if controls:
        # 6 real single-byte tamper controls that must each raise ValueError
        mutations = [
            ("outcome_tracker_offset_0x48", 0x017, 0x01),     # lea rsi,[rdx+0x48] -> +0x49
            ("niche_cmp_imm_1", 0x02E, 0x01),                 # cmp rcx,1 -> cmp rcx,0
            ("double_cmovae_opcode", 0x051, 0x01),            # second cmovae -> cmovb
            ("token_info_stride_0x158", 0x09B, 0x01),         # stride 0x158 -> 0x159
            ("usdc_literal_byte", 0x0EB, 0x01),               # 'U' -> 'T'
            ("hot_body_compiled_byte", None, None),           # flip byte in compiled body.bin
        ]
        for name, off, xor_val in mutations:
            try:
                if off is not None:
                    bad_tb = bytearray(tb)
                    bad_tb[off] ^= xor_val
                    check_target_witnesses(data, secs, rel_map, sym_map, bytes(bad_tb))
                else:
                    bad_sb = bytearray(sb)
                    bad_sb[0x032] ^= 0xFF  # corrupt mov eax, 0xa immediate in body.bin
                    verify_cold_tail_transposition(bytes(bad_sb), tb, doc["compiled"]["relocations"])
            except ValueError as exc:
                rejected.append((name, str(exc)))
            else:
                raise AssertionError(f"Negative control {name} was NOT rejected!")

    if not quiet:
        print(
            f"OK: 0x{TARGET_VA:x}..0x{TARGET_END:x} ({TARGET_SIZE} B) verified against {TARGET_SHA256[:12]}... "
            f"(raw_equal={res['raw_equal_bytes']}/{res['bytes']}, 11/11 external witnesses, "
            f"{len(callers)} GOT callers, relocation_qualified=False [documented 2-block cold-tail transposition])"
        )
        if controls:
            print(f"OK: {len(rejected)}/6 single-byte tamper controls rejected:")
            for name, msg in rejected:
                print(f"  - {name}: {msg}")
    return res, len(callers), len(rejected)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", type=Path)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    if args.generate:
        generate(args.generate)
    if args.check or args.controls or args.rebuild or not args.generate:
        verify(rebuild=args.rebuild, controls=args.controls)


if __name__ == "__main__":
    main()
