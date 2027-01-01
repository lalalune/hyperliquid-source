#!/usr/bin/env python3
"""Forward reconstruction and verification of Node #115 .plt, .init_array, .fini_array,
their 169 .rela.dyn R_X86_64_RELATIVE records, and already-registered .rela.dyn-backed .got slots.

Zero Node #115 .rela.dyn / .plt / .init_array / .fini_array / .got bytes are read prior to
final comparison. All inputs come exclusively from:
  1. Already-registered RE-001-node115-i3929-b/loader.bin (.rela.plt jump slots),
  2. Already-registered research/byte-windows.json (.text constructor/destructor labels),
  3. Already-registered research/data-windows.json .rela.dyn windows (for .got slot addresses),
  4. Live rustc +1.95.0 / rust-lld ELF emission rules verified empirically on a fresh probe PIE.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PKT_REL = "research/work-items/RE-002-i11363-plt-init-fini-got"
SHARD_REL = "research/data-windows/elf-plt-init-fini-got.json"
BIN_NAME = "plt_init_fini_got.bin"

# Node #115 ELF64 section base virtual addresses (from section header table)
PLT_VA = 0x63F0A30
GOT_PLT_VA = 0x64EE158
FINI_ARRAY_VA = 0x63F36C0
INIT_ARRAY_VA = 0x63F36C8
GOT_VA = 0x64DF458
GOT_SIZE = 60672
RELA_DYN_VA = 0x00006B70



def require(cond: bool, msg: str = "verification failed") -> None:
    if not cond:
        raise ValueError(msg)

def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    e_shoff, = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _ty, _fl, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        nm = data[shstr_off + sh_name : data.index(b"\x00", shstr_off + sh_name)].decode("ascii", "replace")
        out[nm] = (sh_addr, sh_offset, sh_size)
    return out


def find_rustc() -> list[str]:
    for cand in (["rustc", "+1.95.0"], ["rustc"]):
        try:
            r = subprocess.run(cand + ["--version"], capture_output=True, text=True, check=False)
            if r.returncode == 0 and "1.95.0" in r.stdout:
                return cand
        except FileNotFoundError:
            continue
    raise RuntimeError("rustc 1.95.0 not found")


def verify_live_rust_lld_rules(rustc_cmd: list[str], tmp: Path) -> dict[str, object]:
    """Compile a minimal Rust PIE with rustc +1.95.0 and verify rust-lld emits:
    (a) Exact x86-64 PLT0 + PLT[i] encoding,
    (b) .init_array.00099 (ARGV_INIT_ARRAY) ordered before unprioritized .init_array,
    (c) All-zero 8-byte disk slots for .init_array, .fini_array, and .rela.dyn-backed .got entries."""
    probe_rs = tmp / "probe.rs"
    probe_bin = tmp / "probe"
    probe_rs.write_text(
        "#![forbid(unsafe_code)]\n"
        "fn main() {\n"
        "    let args: Vec<String> = std::env::args().collect();\n"
        "    std::hint::black_box(args.len());\n"
        "}\n"
    )
    subprocess.run(
        rustc_cmd + ["--edition=2021", "-C", "opt-level=3", str(probe_rs), "-o", str(probe_bin)],
        check=True,
        capture_output=True,
    )
    pb = probe_bin.read_bytes()
    psecs = parse_elf_sections(pb)

    # (a) Verify PLT0 + every PLT[i] stub matches exact encoding
    p_plt_a, p_plt_o, p_plt_s = psecs[".plt"]
    p_gp_a, _, _ = psecs[".got.plt"]
    _, p_rp_o, p_rp_s = psecs[".rela.plt"]
    expected_plt = bytearray()
    expected_plt += b"\xff\x35" + struct.pack("<i", (p_gp_a + 8) - (p_plt_a + 6))
    expected_plt += b"\xff\x25" + struct.pack("<i", (p_gp_a + 16) - (p_plt_a + 12))
    expected_plt += b"\x0f\x1f\x40\x00"
    n_plt = p_rp_s // 24
    require(n_plt >= 1, f"probe .rela.plt too small: {n_plt}")
    for i in range(n_plt):
        r_off, r_info, _ = struct.unpack_from("<QQq", pb, p_rp_o + i * 24)
        require((r_info & 0xFFFFFFFF) == 7)
        pc = p_plt_a + 16 * (i + 1)
        expected_plt += b"\xff\x25" + struct.pack("<i", r_off - (pc + 6))
        expected_plt += b"\x68" + struct.pack("<I", i)
        expected_plt += b"\xe9" + struct.pack("<i", p_plt_a - (pc + 16))
    actual_plt = pb[p_plt_o : p_plt_o + p_plt_s]
    require(bytes(expected_plt) == actual_plt, "live rust-lld .plt encoding mismatch")

    # (b) Verify .init_array / .fini_array / .rela.dyn-backed .got disk slots are all zero
    _, p_rd_o, p_rd_s = psecs[".rela.dyn"]
    p_ia_a, p_ia_o, p_ia_s = psecs[".init_array"]
    p_fa_a, p_fa_o, p_fa_s = psecs[".fini_array"]
    p_got_a, p_got_o, p_got_s = psecs[".got"]
    require(pb[p_ia_o : p_ia_o + p_ia_s] == b"\x00" * p_ia_s, "live probe .init_array non-zero")
    require(pb[p_fa_o : p_fa_o + p_fa_s] == b"\x00" * p_fa_s, "live probe .fini_array non-zero")
    checked_got = 0
    ia_relas = []
    for off in range(0, p_rd_s, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", pb, p_rd_o + off)
        rt = r_info & 0xFFFFFFFF
        if p_got_a <= r_off < p_got_a + p_got_s and rt in (6, 8, 16, 17, 18, 37):
            sl = pb[p_got_o + (r_off - p_got_a) : p_got_o + (r_off - p_got_a) + 8]
            require(sl == b"\x00" * 8, f"live probe .got slot {hex(r_off)} non-zero")
            checked_got += 1
        if p_ia_a <= r_off < p_ia_a + p_ia_s and rt == 8:
            ia_relas.append((r_off, r_add))
    require(checked_got >= 1, f"too few live probe .got slots checked: {checked_got}")
    require(len(ia_relas) >= 2, f"expected >=2 .init_array entries in probe, got {len(ia_relas)}")
    # Verify .init_array[0] (ARGV_INIT_ARRAY .init_array.00099) has higher .text VA than [1] (frame_dummy)
    ia_relas.sort()
    require(ia_relas[0][1] > ia_relas[1][1], "expected .init_array.00099 before crtbeginS frame_dummy")

    return {
        "probe_got_zero_verified": True,
        "probe_init_priority_verified": True,
        "probe_plt_exact": True,
    }


def collect_forward_inputs(repo: Path, pinned_shards: list[str] | None = None) -> dict[str, object]:
    # 1. .rela.plt jump-slot r_offsets from ALREADY-REGISTERED RE-001-node115-i3929-b/loader.bin
    cands = json.loads((repo / "research/work-items/RE-001-node115-i3929-b/candidates.json").read_text())["data_windows"]
    loader = (repo / "research/work-items/RE-001-node115-i3929-b/loader.bin").read_bytes()
    rplt_w = [w for w in cands if w["section"] == ".rela.plt"][0]
    rplt_bytes = loader[rplt_w["source"]["offset"] : rplt_w["source"]["offset"] + rplt_w["source"]["length"]]
    jump_slots: list[int] = []
    for off in range(0, len(rplt_bytes), 24):
        r_off, r_info, _ = struct.unpack_from("<QQq", rplt_bytes, off)
        require((r_info & 0xFFFFFFFF) == 7)
        jump_slots.append(r_off)

    # 2. .init_array (168) + .fini_array (1) targets ONLY from ALREADY-REGISTERED byte-windows.json
    bw = json.loads((repo / "research/byte-windows.json").read_text())
    all_bw = list(bw.get("windows", []))
    for sh in bw.get("shards", []):
        sp = sh["path"] if isinstance(sh, dict) else sh
        p = repo / sp
        if p.exists():
            all_bw.extend(json.loads(p.read_text()).get("windows", []))
    init_prio: list[int] = []
    init_unprio: list[int] = []
    fini_tgts: list[int] = []
    for w in all_bw:
        st = w.get("start")
        if isinstance(st, str):
            st = int(st, 16)
        lbl = w.get("label", "")
        if "ARGV_INIT_ARRAY" in lbl and "init_wrapper" in lbl:
            init_prio.append(st)
        elif (
            "crtbeginS.o frame_dummy" in lbl
            or "__blst_cpuid" in lbl
            or "startup._GLOBAL__sub_I_" in lbl
            or "startup.jemalloc_constructor" in lbl
        ):
            init_unprio.append(st)
        elif "crtbeginS.o __do_global_dtors_aux" in lbl:
            fini_tgts.append(st)
    init_prio.sort()
    init_unprio.sort()
    fini_tgts.sort()
    init_tgts = init_prio + init_unprio
    require(len(init_tgts) == 168, f"expected 168 init_array targets, got {len(init_tgts)}")
    require(len(fini_tgts) == 1, f"expected 1 fini_array target, got {len(fini_tgts)}")

    # 3. .got slots ONLY from ALREADY-REGISTERED .rela.dyn data windows (pinned source shards!)
    dw = json.loads((repo / "research/data-windows.json").read_text())
    active_shards = set(dw.get("shards", []))
    if pinned_shards is not None:
        for sp in pinned_shards:
            require(sp in active_shards, f"pinned source shard missing from data-windows.json: {sp}")
        shard_list = list(pinned_shards)
    else:
        shard_list = [sp for sp in dw.get("shards", []) if sp != SHARD_REL]

    got_slots_set: set[int] = set()
    used_shards: set[str] = set()
    bin_cache: dict[str, bytes] = {}
    for sp in shard_list:
        if sp == SHARD_REL:
            continue
        sh_path = repo / sp
        if not sh_path.exists():
            continue
        sh = json.loads(sh_path.read_text())
        for w in (sh.get("data_windows") or []) + (sh.get("windows") or []):
            if w.get("section") != ".rela.dyn":
                continue
            src = w.get("source") or {}
            spath = src.get("path")
            if not spath:
                continue
            if spath not in bin_cache:
                bin_cache[spath] = (repo / spath).read_bytes()
            raw = bin_cache[spath][src["offset"] : src["offset"] + src["length"]]
            require(len(raw) % 24 == 0)
            found_any = False
            for off in range(0, len(raw), 24):
                r_off, r_info, _ = struct.unpack_from("<QQq", raw, off)
                rt = r_info & 0xFFFFFFFF
                # .got slots are also backed by DTPMOD64/DTPOFF64 (TLS GD/LD pair),
                # TPOFF64 (TLS IE) and IRELATIVE (IFUNC) records, not only
                # GLOB_DAT/RELATIVE; all are zero-filled explicit-addend disk slots.
                if GOT_VA <= r_off < GOT_VA + GOT_SIZE and (r_off - GOT_VA) % 8 == 0 and rt in (6, 8, 16, 17, 18, 37):
                    got_slots_set.add(r_off)
                    found_any = True
            if found_any:
                used_shards.add(sp)
    got_slots = sorted(got_slots_set)
    require(len(got_slots) >= 1350, f"expected >=1350 registered-rela-backed .got slots, got {len(got_slots)}")

    return {
        "jump_slots": jump_slots,
        "fini_targets": fini_tgts,
        "init_targets": init_tgts,
        "got_slots": got_slots,
        "got_source_shards": sorted(used_shards),
    }


def run_emitter(emit_bin: Path, inputs: dict[str, object]) -> bytes:
    lines = [f"PLT_VA {hex(PLT_VA)}", f"GOT_PLT_VA {hex(GOT_PLT_VA)}"]
    lines.extend(f"JUMP_SLOT {hex(x)}" for x in inputs["jump_slots"])
    lines.append(f"FINI_VA {hex(FINI_ARRAY_VA)}")
    lines.extend(f"FINI_TGT {hex(x)}" for x in inputs["fini_targets"])
    lines.append(f"INIT_VA {hex(INIT_ARRAY_VA)}")
    lines.extend(f"INIT_TGT {hex(x)}" for x in inputs["init_targets"])
    lines.extend(f"GOT_SLOT {hex(x)}" for x in inputs["got_slots"])
    r = subprocess.run([str(emit_bin)], input="\n".join(lines).encode(), capture_output=True, check=True)
    return r.stdout


def coalesce_ranges(addrs: list[int], stride: int) -> list[tuple[int, int]]:
    if not addrs:
        return []
    out: list[tuple[int, int]] = []
    s = addrs[0]
    e = s + stride
    for a in addrs[1:]:
        if a == e:
            e += stride
        else:
            out.append((s, e - s))
            s = a
            e = a + stride
    out.append((s, e - s))
    return out


def verify_against_target(payload: bytes, inputs: dict[str, object], node_bytes: bytes) -> tuple[list[dict[str, object]], dict[str, int]]:
    secs = parse_elf_sections(node_bytes)

    def read_va(sec: str, va: int, sz: int) -> bytes:
        sa, so, ss = secs[sec]
        require(sa <= va and va + sz <= sa + ss, f"{sec} range {hex(va)}+{sz} OOB")
        return node_bytes[so + (va - sa) : so + (va - sa) + sz]

    n_jump = len(inputs["jump_slots"])
    n_fini = len(inputs["fini_targets"])
    n_init = len(inputs["init_targets"])
    n_got = len(inputs["got_slots"])

    plt_len = (n_jump + 1) * 16
    fini_len = n_fini * 8
    init_len = n_init * 8
    rela_len = (n_fini + n_init) * 24
    got_len = n_got * 8
    require(len(payload) == plt_len + fini_len + init_len + rela_len + got_len)

    off = 0
    windows: list[dict[str, object]] = []
    by_sec: dict[str, int] = {}

    def add_win(wid: str, sec: str, va: int, sz: int, bin_off: int, label: str, basis: str) -> None:
        emitted = payload[bin_off : bin_off + sz]
        actual = read_va(sec, va, sz)
        require(emitted == actual, f"MISMATCH in {wid} ({sec} @ {hex(va)}, {sz} B)")
        h = sha256_bytes(emitted)
        windows.append({
            "id": wid,
            "target": "node115",
            "component": "foundation",
            "dependency": "native-libraries",
            "label": label,
            "section": sec,
            "address": va,
            "size": sz,
            "target_body_sha256": h,
            "source": {
                "path": f"{PKT_REL}/{BIN_NAME}",
                "encoding": "binary",
                "offset": bin_off,
                "length": sz,
                "body_sha256": h,
            },
            "source_kind": "Rust 1.95.0 forward ELF64 PLT/init/fini/GOT serializer + rust-lld probe",
            "boundary_basis": basis,
            "evidence": f"{PKT_REL}/offline.txt",
        })
        by_sec[sec] = by_sec.get(sec, 0) + sz

    # 1. .plt
    add_win(
        "node115-i11363-plt-full",
        ".plt",
        PLT_VA,
        plt_len,
        off,
        f"ELF64 x86-64 .plt (PLT0 + {n_jump} JUMP_SLOT stubs)",
        "Complete file-backed .plt section derived from registered .rela.plt and .got.plt",
    )
    off += plt_len

    # 2. .fini_array
    add_win(
        "node115-i11363-fini-array-full",
        ".fini_array",
        FINI_ARRAY_VA,
        fini_len,
        off,
        "ELF64 .fini_array (1 explicit-addend RELA slot)",
        "Complete file-backed .fini_array section",
    )
    off += fini_len

    # 3. .init_array
    add_win(
        "node115-i11363-init-array-full",
        ".init_array",
        INIT_ARRAY_VA,
        init_len,
        off,
        f"ELF64 .init_array ({n_init} explicit-addend RELA slots)",
        "Complete file-backed .init_array section",
    )
    off += init_len

    # 4. .rela.dyn records for .fini_array + .init_array
    # Locate the exact .rela.dyn VA range corresponding to r_offset in [FINI_ARRAY_VA, INIT_ARRAY_VA + init_len)
    ra, ro, rs = secs[".rela.dyn"]
    rela_pos: dict[int, int] = {}
    for i in range(0, rs, 24):
        r_off_t, = struct.unpack_from("<Q", node_bytes, ro + i)
        if FINI_ARRAY_VA <= r_off_t < INIT_ARRAY_VA + init_len:
            rela_pos[r_off_t] = ra + i
    emitted_relas = []
    for k in range(n_fini + n_init):
        rec_off = off + k * 24
        r_off, _, _ = struct.unpack_from("<QQq", payload, rec_off)
        require(r_off in rela_pos, f"emitted r_offset {hex(r_off)} absent from target .rela.dyn")
        emitted_relas.append((rela_pos[r_off], rec_off))
    # Verify emitted records are contiguous in .rela.dyn!
    emitted_relas.sort()
    # Group contiguous .rela.dyn VAs with contiguous payload offsets
    groups: list[tuple[int, int, int]] = []
    g_va, g_po, g_sz = emitted_relas[0][0], emitted_relas[0][1], 24
    for va, po in emitted_relas[1:]:
        if va == g_va + g_sz and po == g_po + g_sz:
            g_sz += 24
        else:
            groups.append((g_va, g_po, g_sz))
            g_va, g_po, g_sz = va, po, 24
    groups.append((g_va, g_po, g_sz))
    for g_va, g_po, g_sz in groups:
        add_win(
            f"node115-i11363-rela-init-fini-{g_va:x}",
            ".rela.dyn",
            g_va,
            g_sz,
            g_po,
            f"ELF64 .rela.dyn R_X86_64_RELATIVE for .fini_array/.init_array ({g_sz // 24} entries)",
            "Contiguous .rela.dyn R_X86_64_RELATIVE records forward-ordered from registered constructors",
        )
    off += rela_len

    # 5. .got windows (coalesced contiguous runs of already-registered .rela.dyn-backed slots)
    got_runs = coalesce_ranges(inputs["got_slots"], 8)
    g_off = off
    for g_va, g_sz in got_runs:
        add_win(
            f"node115-i11363-got-{g_va:x}",
            ".got",
            g_va,
            g_sz,
            g_off,
            f"ELF64 .got explicit-addend RELA disk slots ({g_sz // 8} entries @ {hex(g_va)})",
            "Contiguous .got slots backed by already-registered .rela.dyn entries",
        )
        g_off += g_sz
    require(g_off == len(payload))

    return windows, by_sec


def run_corruption_controls(emit_bin: Path, inputs: dict[str, object], node_bytes: bytes) -> int:
    rejected = 0

    # Control 1: flip a PLT jump-slot r_offset by +8
    bad1 = {k: list(v) for k, v in inputs.items() if k != "got_source_shards"}
    bad1["jump_slots"][0] += 8
    p1 = run_emitter(emit_bin, bad1)
    try:
        verify_against_target(p1, bad1, node_bytes)
        raise RuntimeError("control 1 unexpectedly passed")
    except ValueError:
        rejected += 1

    # Control 2: break .init_array.00099 priority (swap [0] and [1])
    bad2 = {k: list(v) for k, v in inputs.items() if k != "got_source_shards"}
    bad2["init_targets"][0], bad2["init_targets"][1] = bad2["init_targets"][1], bad2["init_targets"][0]
    p2 = run_emitter(emit_bin, bad2)
    try:
        verify_against_target(p2, bad2, node_bytes)
        raise RuntimeError("control 2 unexpectedly passed")
    except ValueError:
        rejected += 1

    # Control 3: mutate a .got disk byte to non-zero
    p3 = bytearray(run_emitter(emit_bin, inputs))
    p3[-1] ^= 0x01
    try:
        verify_against_target(bytes(p3), inputs, node_bytes)
        raise RuntimeError("control 3 unexpectedly passed")
    except ValueError:
        rejected += 1

    # Control 4: mutate .fini_array constructor addend by +16
    bad4 = {k: list(v) for k, v in inputs.items() if k != "got_source_shards"}
    bad4["fini_targets"][0] += 16
    p4 = run_emitter(emit_bin, bad4)
    try:
        verify_against_target(p4, bad4, node_bytes)
        raise RuntimeError("control 4 unexpectedly passed")
    except ValueError:
        rejected += 1

    # Control 5: corrupt a PLT0 opcode byte
    p5 = bytearray(run_emitter(emit_bin, inputs))
    p5[0] ^= 0xFF
    try:
        verify_against_target(bytes(p5), inputs, node_bytes)
        raise RuntimeError("control 5 unexpectedly passed")
    except ValueError:
        rejected += 1

    require(rejected == 5)
    return rejected


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=".")
    ap.add_argument("--pkt-dir", default=None)
    ap.add_argument("--shard-out", default=None)
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    pkt_dir = Path(args.pkt_dir).resolve() if args.pkt_dir else (repo / PKT_REL)
    shard_out = Path(args.shard_out).resolve() if args.shard_out else (repo / SHARD_REL)

    node_path = repo / "artifacts/node/115/hl-node"
    node_bytes = node_path.read_bytes()
    actual_sha = sha256_bytes(node_bytes)
    require(actual_sha == TARGET_SHA256, f"target SHA mismatch: {actual_sha}")

    rustc_cmd = find_rustc()
    shards_file = pkt_dir / "source_shards.json"
    pinned = json.loads(shards_file.read_text()) if (args.check and shards_file.exists()) else None
    inputs = collect_forward_inputs(repo, pinned_shards=pinned)

    with tempfile.TemporaryDirectory(prefix="hl115-plt-got-") as td:
        tmp = Path(td)
        probe_res = verify_live_rust_lld_rules(rustc_cmd, tmp)
        emit_bin = tmp / "emit"
        subprocess.run(
            rustc_cmd + ["--edition=2021", "-C", "opt-level=3", str(pkt_dir / "emit.rs"), "-o", str(emit_bin)],
            check=True,
            capture_output=True,
        )
        payload = run_emitter(emit_bin, inputs)
        windows, by_sec = verify_against_target(payload, inputs, node_bytes)
        rejected = run_corruption_controls(emit_bin, inputs, node_bytes)

    total_bytes = sum(by_sec.values())
    payload_sha = sha256_bytes(payload)

    summary_lines = [
        f"target_sha256: {TARGET_SHA256}",
        f"payload_bytes: {total_bytes}",
        f"payload_sha256: {payload_sha}",
        f"windows: {len(windows)}",
        f"sections: {json.dumps(dict(sorted(by_sec.items())), sort_keys=True)}",
        f"live_rust_lld_probe: {json.dumps(probe_res, sort_keys=True)}",
        f"corruption_controls_rejected: {rejected}/5",
        "exact_match: True",
    ]
    summary_text = "\n".join(summary_lines) + "\n"

    if args.generate:
        (pkt_dir / "source_shards.json").write_text(json.dumps(inputs["got_source_shards"], indent=2, sort_keys=True) + "\n")
        (pkt_dir / BIN_NAME).write_bytes(payload)
        (pkt_dir / "offline.txt").write_text(summary_text)
        shard_obj = {
            "schema_version": 1,
            "windows": [],
            "data_windows": windows,
        }
        shard_out.parent.mkdir(parents=True, exist_ok=True)
        shard_out.write_text(json.dumps(shard_obj, indent=2, sort_keys=True) + "\n")
    elif args.check:
        disk_bin = (pkt_dir / BIN_NAME).read_bytes()
        require(disk_bin == payload, "checked-in plt_init_fini_got.bin does not match fresh Rust rebuild")
        disk_shard = json.loads(shard_out.read_text())
        require(disk_shard["data_windows"] == windows, "checked-in shard does not match fresh forward rebuild")
        disk_offline = (pkt_dir / "offline.txt").read_text()
        require(disk_offline == summary_text, "offline.txt mismatch")

    print(summary_text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
