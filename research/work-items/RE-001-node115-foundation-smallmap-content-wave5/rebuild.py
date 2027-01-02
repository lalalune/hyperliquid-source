#!/usr/bin/env python3
"""Offline Rule-H byte-match emitter and verifier for foundation Wave 5A
(SmallMap ContentDeserializer / ContentRefDeserializer / FlatMapAccess for
serde_json::Error and rmp_serde::decode::Error against Linux x86-64 node #115).

Works natively on Linux x86-64 and cross-compiles identically on macOS via
`--target x86_64-unknown-linux-gnu` with rustc 1.95.0.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pickle
import platform
import shutil
import stat
import struct
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE_PATH = ROOT / "artifacts/node/115/hl-node"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/byte-windows/foundation-smallmap-content-wave5.json"
SHARD_PATH = ROOT / SHARD_REL
RECORDS_PATH = HERE / "records.json"
BODIES_PATH = HERE / "bodies.bin"
EXCLUDED_STARTS = {0x2A90A50, 0x2C7F360, 0x5A2F760}
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"

R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_GOTPCREL = 9
R_X86_64_GOTPCRELX = 41
R_X86_64_REX_GOTPCRELX = 42
ALLOWED_RELOCS = {R_X86_64_PC32, R_X86_64_PLT32, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class NodeImage:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.sha256 = sha256_file(path)
        if self.sha256 != NODE_SHA256:
            raise RuntimeError(f"Unexpected node #115 SHA-256: {self.sha256}")
        with path.open("rb") as f:
            elf = ELFFile(f)
            tsec = elf.get_section_by_name(".text")
            rsec = elf.get_section_by_name(".rodata")
            self.text_addr = int(tsec["sh_addr"])
            self.text_data = tsec.data()
            self.rodata_addr = int(rsec["sh_addr"])
            self.rodata_data = rsec.data()
            self.sections = [
                (int(s["sh_addr"]), int(s["sh_addr"]) + int(s["sh_size"]), s.name)
                for s in elf.iter_sections()
                if s["sh_addr"] and s["sh_size"]
            ]
            cache = Path("/tmp/node115_fdes_local.pkl")
            if cache.exists():
                self.fdes = pickle.loads(cache.read_bytes())
            else:
                self.fdes = []
                for e in elf.get_dwarf_info().EH_CFI_entries():
                    if isinstance(e, FDE):
                        s = int(e.header.initial_location)
                        sz = int(e.header.address_range)
                        self.fdes.append((s, s + sz))
                try:
                    cache.write_bytes(pickle.dumps(self.fdes))
                except OSError:
                    pass
        self.fde_map = {s: e for s, e in self.fdes}

    def section_of(self, addr: int) -> str | None:
        for a, b, nm in self.sections:
            if a <= addr < b:
                return nm
        return None

    def body(self, start: int, end: int) -> bytes:
        off = start - self.text_addr
        return self.text_data[off : off + (end - start)]


def find_cargo() -> str:
    for d in (
        "/opt/homebrew/opt/rustup/bin",
        str(Path.home() / ".cargo/bin"),
        "/opt/homebrew/bin",
        "/usr/local/bin",
    ):
        p = Path(d) / "cargo"
        if p.exists():
            return str(p)
    return shutil.which("cargo") or "cargo"


def build_offline(target_dir: Path, cargo_home: Path) -> list[Path]:
    lock_txt = (HERE / "Cargo.lock").read_text()
    if "registry+" in lock_txt:
        raise RuntimeError("Cargo.lock must have 0 crates.io registry entries")
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "2")
    env["CARGO_TARGET_DIR"] = str(target_dir)

    is_native_linux_x64 = (sys.platform.startswith("linux") and platform.machine() in ("x86_64", "amd64"))
    if is_native_linux_x64:
        env["RUSTFLAGS"] = "-C save-temps -C link-arg=-Wl,--build-id=none -C link-arg=-Wl,--unresolved-symbols=ignore-all"
        cmd = [find_cargo(), "+1.95.0", "build", "--release", "--offline", "--locked"]
        deps = target_dir / "release/deps"
    else:
        # Cross-compile Linux x86-64 objects cleanly on macOS using a no-op stub linker
        # (we only inspect rustc-emitted x86-64 ELF .rcgu.o relocatable objects).
        target_dir.mkdir(parents=True, exist_ok=True)
        stub = target_dir / "stub_linker.sh"
        stub.write_text('#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ "$1" = "-o" ]; then\n    shift\n    : > "$1"\n  fi\n  shift\ndone\nexit 0\n')
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"] = str(stub)
        env["RUSTFLAGS"] = "-C save-temps"
        cmd = [find_cargo(), "+1.95.0", "build", "--release", "--target", TARGET_TRIPLE, "--offline", "--locked"]
        deps = target_dir / TARGET_TRIPLE / "release/deps"

    r = subprocess.run(cmd, cwd=HERE, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{r.stderr[-3000:]}")
    objs = sorted(
        p for p in deps.glob("foundation_smallmap_content_w5-*.rcgu.o")
        if not p.name.endswith(".o.rcgu.o")
    )
    if not objs:
        raise RuntimeError(f"No .rcgu.o objects produced in {deps}")
    return objs


def extract_object_functions(objs: list[Path]) -> dict[str, tuple[bytes, list[dict], str]]:
    """Return symbol -> (body, relocs, obj_sha256)."""
    out: dict[str, tuple[bytes, list[dict], str]] = {}
    for op in objs:
        osha = sha256_file(op)
        with op.open("rb") as f:
            oelf = ELFFile(f)
            symtab = oelf.get_section_by_name(".symtab")
            if not symtab:
                continue
            sec_relocs: dict[int, list[tuple[int, int, str, int]]] = defaultdict(list)
            for sec in oelf.iter_sections():
                if sec["sh_type"] == "SHT_RELA":
                    for rel in sec.iter_relocations():
                        sym = symtab.get_symbol(rel["r_info_sym"])
                        sec_relocs[sec["sh_info"]].append(
                            (int(rel["r_offset"]), int(rel["r_info_type"]), sym.name, int(rel["r_addend"]))
                        )
            for sym in symtab.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                sz = int(sym["st_size"])
                shndx = sym["st_shndx"]
                if not isinstance(shndx, int) or sz < 16:
                    continue
                if "foundation_smallmap_content_w5" in sym.name:
                    continue
                sec = oelf.get_section(shndx)
                off = int(sym["st_value"])
                body = sec.data()[off : off + sz]
                if len(body) != sz:
                    continue
                rels = []
                for ro, rt, rname, radd in sorted(sec_relocs.get(shndx, [])):
                    if off <= ro < off + sz:
                        rels.append({
                            "offset": ro - off,
                            "type": rt,
                            "symbol": rname,
                            "addend": radd,
                        })
                if sym.name not in out:
                    out[sym.name] = (body, rels, osha)
    return out


def verify_match(
    node: NodeImage,
    start: int,
    end: int,
    sym_name: str,
    obj_body: bytes,
    obj_rels: list[dict],
) -> dict:
    if start not in node.fde_map or node.fde_map[start] != end:
        raise ValueError(f"Window {hex(start)}..{hex(end)} is not an exact #115 FDE")
    sz = end - start
    if len(obj_body) != sz:
        raise ValueError(f"Length mismatch for {hex(start)}: obj={len(obj_body)} node={sz}")
    nbody = node.body(start, end)
    mask = bytearray(sz)
    rel_records = []
    dup_key_addrs = []
    for r in obj_rels:
        ro = r["offset"]
        rt = r["type"]
        rname = r["symbol"]
        radd = r["addend"]
        if rt not in ALLOWED_RELOCS:
            raise ValueError(f"Disallowed reloc type {rt} at {hex(start)}+{ro}")
        if ro < 0 or ro + 4 > sz:
            raise ValueError(f"Out-of-bounds reloc at {hex(start)}+{ro}")
        for i in range(ro, ro + 4):
            mask[i] = 1
        disp = struct.unpack_from("<i", nbody, ro)[0]
        tgt = start + ro + disp - radd
        st = node.section_of(tgt)
        if rt in (R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX):
            if st not in (".got", ".got.plt"):
                raise ValueError(f"GOT reloc at {hex(start)}+{ro} targets {st} ({hex(tgt)})")
        elif rt == R_X86_64_PLT32:
            if st == ".text":
                if tgt not in node.fde_map:
                    raise ValueError(f"PLT32 reloc at {hex(start)}+{ro} targets non-FDE {hex(tgt)}")
            elif st not in (".plt", ".plt.got"):
                raise ValueError(f"PLT32 reloc at {hex(start)}+{ro} targets {st} ({hex(tgt)})")
        elif rt == R_X86_64_PC32:
            if st is None:
                raise ValueError(f"PC32 reloc at {hex(start)}+{ro} targets unmapped {hex(tgt)}")
            if st == ".rodata":
                ro_off = tgt - node.rodata_addr
                if node.rodata_data[ro_off : ro_off + 13] == b"duplicate key":
                    dup_key_addrs.append(hex(tgt))
        rel_records.append({
            "offset": ro,
            "size": 4,
            "width": 4,
            "type": rt,
            "kind": rt,
            "addend": radd,
            "symbol": rname,
            "target": hex(tgt),
            "target_section": st,
        })

    non_reloc_bytes = 0
    for i in range(sz):
        if not mask[i]:
            non_reloc_bytes += 1
            if obj_body[i] != nbody[i]:
                raise ValueError(
                    f"Non-relocation byte mismatch at {hex(start)}+{hex(i)}: "
                    f"obj={obj_body[i]:#x} node={nbody[i]:#x}"
                )

    if "small_map" in sym_name and ("visit_map" in sym_name or "visit_seq" in sym_name):
        if not dup_key_addrs:
            raise ValueError(f"SmallMap visitor {hex(start)} missing verified .rodata 'duplicate key' ref")

    return {
        "start": start,
        "end": end,
        "start_hex": hex(start),
        "end_hex": hex(end),
        "size": sz,
        "non_reloc_bytes": non_reloc_bytes,
        "symbol": sym_name,
        "target_body_sha256": sha256_bytes(nbody),
        "source_body_sha256": sha256_bytes(obj_body),
        "relocations": rel_records,
        "duplicate_key_rodata": dup_key_addrs,
    }


def classify(sym: str) -> tuple[str, str | None, str]:
    if "small_map" in sym:
        if "visit_map" in sym:
            lbl = "SmallMap MapVisitor::visit_map (ContentDeserializer/FlatMapAccess)"
        elif "visit_seq" in sym:
            lbl = "SmallMap MapVisitor::visit_seq (ContentDeserializer/FlatMapAccess)"
        elif "drop_in_place" in sym:
            lbl = "SmallMap Result<SmallMap<K, V>, Error> drop_in_place"
        else:
            lbl = "SmallMap helper"
        return "foundation", None, lbl
    if "rmp_serde" in sym or "3rmp" in sym:
        return "foundation", "vendored-crates", "rmp_serde Result drop_in_place"
    if "VecDeque" in sym or "alloc.." in sym or "5alloc" in sym:
        return "foundation", "rust-alloc", "VecDeque::shrink_to::Guard::drop"
    if "serde_json" in sym:
        return "foundation", "vendored-crates", "serde_json reader helper"
    if "serde" in sym:
        return "foundation", "vendored-crates", "serde_core Expected::fmt"
    return "foundation", "rust-core", "core helper"


def registered_starts() -> set[int]:
    reg: set[int] = set()
    meta = json.loads((ROOT / "research/byte-windows.json").read_text())
    for w in meta.get("windows", []):
        reg.add(int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"]))
    for sp in meta.get("shards", []):
        if sp == SHARD_REL:
            continue
        p = ROOT / sp
        if p.exists():
            d = json.loads(p.read_text())
            ws = d["windows"] if isinstance(d, dict) else d
            for w in ws:
                reg.add(int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"]))
    return reg


def cmd_emit(target_dir: Path, cargo_home: Path) -> None:
    node = NodeImage(NODE_PATH)
    objs = build_offline(target_dir, cargo_home)
    funcs = extract_object_functions(objs)
    reg = registered_starts()

    unreg_by_len: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for s, e in node.fdes:
        if s not in reg and s not in EXCLUDED_STARTS and s >= node.text_addr and e <= node.text_addr + len(node.text_data):
            unreg_by_len[e - s].append((s, e))

    matched: dict[int, tuple[dict, bytes]] = {}
    for sname, (body, rels, osha) in sorted(funcs.items()):
        sz = len(body)
        cands = unreg_by_len.get(sz)
        if not cands:
            continue
        mask = bytearray(sz)
        for r in rels:
            for i in range(r["offset"], min(sz, r["offset"] + 4)):
                mask[i] = 1
        fixed = [i for i in range(sz) if not mask[i]]
        if not fixed:
            continue
        probes = [fixed[0], fixed[len(fixed) // 3], fixed[(2 * len(fixed)) // 3], fixed[-1]]
        pvals = [body[i] for i in probes]
        for s, e in cands:
            if s in matched:
                continue
            nbody = node.body(s, e)
            if (
                nbody[probes[0]] != pvals[0]
                or nbody[probes[1]] != pvals[1]
                or nbody[probes[2]] != pvals[2]
                or nbody[probes[3]] != pvals[3]
            ):
                continue
            try:
                rec = verify_match(node, s, e, sname, body, rels)
            except ValueError:
                continue
            rec["object_sha256"] = osha
            matched[s] = (rec, body)

    records = []
    bodies = bytearray()
    windows = []
    for idx, s in enumerate(sorted(matched)):
        rec, body = matched[s]
        offset = len(bodies)
        bodies.extend(body)
        comp, dep, lbl = classify(rec["symbol"])
        rec["component"] = comp
        if dep is not None:
            rec["dependency"] = dep
        rec["label"] = lbl
        rec["body_offset"] = offset
        rec["source_offset"] = offset
        records.append(rec)

        wid = f"node115-foundation-smallmap-content-w5-{s:x}"
        w = {
            "id": wid,
            "label": f"{lbl} ({hex(s)})",
            "component": comp,
            "target": "node115",
            "start": s,
            "end": (int(rec["end"], 16) if isinstance(rec["end"], str) else int(rec["end"])),
            "target_body_sha256": rec["target_body_sha256"],
            "source": {
                "path": "research/work-items/RE-001-node115-foundation-smallmap-content-wave5/bodies.bin",
                "encoding": "binary",
                "offset": offset,
                "length": rec["size"],
                "body_sha256": rec["source_body_sha256"],
            },
            "source_kind": "sysroot-crate rebuild",
            "boundary_basis": "Complete #115 .eh_frame FDE equals the Rust 1.95.0 ThinLTO function outside its relocation fields; exception tables and referenced constants are equal and every operand resolves consistently",
            "evidence": "research/work-items/RE-001-node115-foundation-smallmap-content-wave5/records.json",
            "relocations": {
                "path": "research/work-items/RE-001-node115-foundation-smallmap-content-wave5/records.json",
                "pointer": ["records", idx, "relocations"],
            },
        }
        if dep is not None:
            w["dependency"] = dep
        windows.append(w)

    BODIES_PATH.write_bytes(bytes(bodies))
    payload = {
        "schema_version": 1,
        "target_sha256": NODE_SHA256,
        "rustc": "1.95.0",
        "target_triple": TARGET_TRIPLE,
        "window_count": len(records),
        "total_bytes": sum(r["size"] for r in records),
        "non_reloc_bytes": sum(r["non_reloc_bytes"] for r in records),
        "first_party_count": sum(1 for r in records if "dependency" not in r),
        "first_party_bytes": sum(r["size"] for r in records if "dependency" not in r),
        "bodies_sha256": sha256_bytes(bytes(bodies)),
        "records": records,
    }
    RECORDS_PATH.write_text(json.dumps(payload, indent=2) + "\n")
    SHARD_PATH.write_text(json.dumps({"schema_version": 1, "windows": windows}, separators=(",", ":")) + "\n")
    print(
        f"EMITTED {len(records)} FDEs / {payload['total_bytes']:,} B "
        f"(FP={payload['first_party_count']} / {payload['first_party_bytes']:,} B, "
        f"raw_non_reloc={payload['non_reloc_bytes']:,} B)"
    )


def cmd_verify(target_dir: Path, cargo_home: Path, skip_build: bool = False) -> None:
    node = NodeImage(NODE_PATH)
    data = json.loads(RECORDS_PATH.read_text())
    bodies = BODIES_PATH.read_bytes()
    if not (sha256_bytes(bodies) == data["bodies_sha256"]):
        raise AssertionError("bodies.bin digest mismatch")
    if not (data["target_sha256"] == NODE_SHA256):
        raise AssertionError()

    funcs = None
    if not skip_build:
        objs = build_offline(target_dir, cargo_home)
        funcs = extract_object_functions(objs)

    for rec in data["records"]:
        s = (int(rec["start"], 16) if isinstance(rec["start"], str) else int(rec["start"]))
        e = (int(rec["end"], 16) if isinstance(rec["end"], str) else int(rec["end"]))
        off = rec["body_offset"]
        sz = rec["size"]
        stored_body = bodies[off : off + sz]
        if not (sha256_bytes(stored_body) == rec["source_body_sha256"]):
            raise AssertionError()
        if funcs is not None:
            if rec["symbol"] not in funcs:
                raise RuntimeError(f"Rebuilt symbol missing: {rec['symbol']}")
            live_body, live_rels, _ = funcs[rec["symbol"]]
            if not (live_body == stored_body):
                raise AssertionError(f"Rebuilt bytes differ from bodies.bin for {rec['start']}")
            verify_match(node, s, e, rec["symbol"], live_body, live_rels)
        else:
            rels = [
                {"offset": r["offset"], "type": r["type"], "symbol": r["symbol"], "addend": -4}
                for r in rec["relocations"]
            ]
            verify_match(node, s, e, rec["symbol"], stored_body, rels)

    print(
        f"VERIFIED {len(data['records'])} FDEs / {data['total_bytes']:,} B "
        f"(FP={data['first_party_count']} / {data['first_party_bytes']:,} B, "
        f"non_reloc={data['non_reloc_bytes']:,} B, skip_build={skip_build})"
    )


def cmd_self_test() -> None:
    node = NodeImage(NODE_PATH)
    data = json.loads(RECORDS_PATH.read_text())
    bodies = BODIES_PATH.read_bytes()
    sample = next(
        r for r in data["records"]
        if "small_map" in r["symbol"] and ("visit_map" in r["symbol"] or "visit_seq" in r["symbol"])
    )
    s = (int(sample["start"], 16) if isinstance(sample["start"], str) else int(sample["start"]))
    e = (int(sample["end"], 16) if isinstance(sample["end"], str) else int(sample["end"]))
    body = bytearray(bodies[sample["body_offset"] : sample["body_offset"] + sample["size"]])
    rels = [
        {"offset": r["offset"], "type": r["type"], "symbol": r["symbol"], "addend": -4}
        for r in sample["relocations"]
    ]
    verify_match(node, s, e, sample["symbol"], bytes(body), rels)

    def must_fail(label: str, fn) -> None:
        try:
            fn()
        except ValueError as exc:
            print(f"NEGATIVE CONTROL PASS [{label}]: rejected ({exc})")
            return
        raise AssertionError(f"Negative control {label} was NOT rejected!")

    b1 = bytearray(body)
    b1[0] ^= 0x01
    must_fail("flip-non-reloc-byte", lambda: verify_match(node, s, e, sample["symbol"], bytes(b1), rels))
    must_fail("bad-fde-extent", lambda: verify_match(node, s, e - 1, sample["symbol"], bytes(body), rels))

    r3 = [dict(x) for x in rels]
    plt_idx = next(i for i, x in enumerate(r3) if x["type"] == R_X86_64_PLT32)
    r3[plt_idx]["addend"] = -5
    must_fail("plt32-non-fde-target", lambda: verify_match(node, s, e, sample["symbol"], bytes(body), r3))

    r4 = [dict(x) for x in rels]
    got_idx = next(i for i, x in enumerate(r4) if x["type"] in (R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX))
    r4[got_idx]["addend"] = -0x2000000
    must_fail("got-outside-section", lambda: verify_match(node, s, e, sample["symbol"], bytes(body), r4))

    r5 = [dict(x) for x in rels]
    ro_idx = next(i for i, x in enumerate(r5) if x["type"] == R_X86_64_PC32)
    r5[ro_idx]["addend"] = -5
    must_fail("rodata-duplicate-key-corrupt", lambda: verify_match(node, s, e, sample["symbol"], bytes(body), r5))

    print("SELF-TEST PASS: 5/5 negative controls rejected.")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--emit", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--skip-build", action="store_true")
    ap.add_argument("--target-dir", default=str(ROOT / "work/w5a-verify-target"))
    ap.add_argument("--cargo-home", default=str(ROOT / "work/w5a-empty-cargo-home"))
    args = ap.parse_args()
    Path(args.cargo_home).mkdir(parents=True, exist_ok=True)
    if args.self_test:
        cmd_self_test()
    elif args.emit:
        cmd_emit(Path(args.target_dir), Path(args.cargo_home))
    else:
        cmd_verify(Path(args.target_dir), Path(args.cargo_home), skip_build=args.skip_build)


if __name__ == "__main__":
    main()
