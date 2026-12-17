#!/usr/bin/env python3
"""Rebuild, byte-compare and authenticate this packet's node #115 windows.

Reads spec.json (hand-written claims) and records.json/bodies.bin (generated).
  --generate   build the ThinLTO harness, compare against the target and write records.json/bodies.bin
  (default)    authenticate target + committed records, rebuild and require identical bodies
  --self-test  additionally require every negative control to be rejected
  --no-build   skip the live rebuild (static comparison of committed bodies only)
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SPEC = json.loads((HERE / "spec.json").read_text(encoding="utf-8"))
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
RECORDS = HERE / "records.json"
BODIES = HERE / "bodies.bin"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Target:
    def __init__(self) -> None:
        self.data = (ROOT / TARGET_REL).read_bytes()
        if len(self.data) != TARGET_SIZE or sha(self.data) != TARGET_SHA256:
            raise AssertionError("node #115 target identity mismatch")
        self.secs = sections(self.data)
        self._fdes = None
        self._rela = None

    def off(self, va: int) -> int:
        for s in self.secs:
            if s["address"] and s["type"] != 8 and s["address"] <= va < s["address"] + s["size"]:
                return s["offset"] + va - s["address"]
        raise AssertionError(f"VA {va:#x} is not file-backed")

    def read(self, va: int, n: int) -> bytes:
        o = self.off(va)
        return self.data[o:o + n]

    def rela_addend(self, slot: int):
        """Addend of the R_X86_64_RELATIVE entry applied at `slot`, or None."""
        if self._rela is None:
            sec = next(s for s in self.secs if s["name"] == ".rela.dyn")
            self._rela = {}
            for o in range(sec["offset"], sec["offset"] + sec["size"], 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", self.data, o)
                if r_info & 0xFFFFFFFF == 8:
                    self._rela[r_offset] = r_addend
        return self._rela.get(slot)

    def fde_end(self, start: int) -> int:
        if self._fdes is None:
            _, fdes = eh_frame_records(self.data, self.secs)
            self._fdes = {}
            for f in fdes:
                if f["start"] in self._fdes:
                    raise AssertionError(f"duplicate FDE start {f['start']:#x}")
                self._fdes[f["start"]] = f["end"]
        if start not in self._fdes:
            raise AssertionError(f"no .eh_frame FDE starts at {start:#x}")
        return self._fdes[start]


def compile_objects() -> tuple[list[tuple[str, bytes, list]], str]:
    """Build the ThinLTO harness with the pinned cargo/rustc and return post-LTO FUNC bodies.

    The harness is a PIE binary crate (jemalloc global allocator, opt-level 3,
    overflow checks, thin LTO). `-C save-temps` keeps the post-LTO object of the
    harness crate; its relocations are still unresolved, so nothing from the linked
    binary is compared. Set NODE115_CL_EVM_TARGET_DIR to reuse a cargo target dir.
    """
    build = SPEC["build"]
    version = subprocess.check_output(["rustc", build["toolchain"], "--version"], text=True).strip()
    if version != build["rustc_version"]:
        raise AssertionError(f"unexpected rustc: {version}")
    env = dict(os.environ)
    env.update({"RUSTFLAGS": build["rustflags"], "CARGO_NET_OFFLINE": "true"})
    env.setdefault("CARGO_BUILD_JOBS", "2")
    out: dict[tuple[str, bytes], list] = {}

    def run(target_dir: str) -> None:
        env["CARGO_TARGET_DIR"] = target_dir
        subprocess.run(
            ["cargo", build["toolchain"], *build["cargo_args"], "--manifest-path", str(ROOT / build["manifest"])],
            check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deps = Path(target_dir) / build["target_triple"] / "release" / "deps"
        for obj in sorted(deps.glob(build["object_glob"])):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            for syms, body, rels in object_functions(data):
                out[(syms[0], body)] = rels

    reuse = os.environ.get("NODE115_CL_EVM_TARGET_DIR")
    if reuse:
        run(reuse)
    else:
        with tempfile.TemporaryDirectory(prefix="cl-evm-verify-") as td:
            run(td)
    return [(sym, body, rels) for (sym, body), rels in out.items()], version


def reloc_rows(body: bytes, target: bytes, rels: list) -> list[dict]:
    rows = []
    for off, kind, addend in rels:
        row = {"offset": off, "type": kind, "addend": addend, "width": 4}
        if kind in (41, 42) and body[off - 2] == 0x8B and target[off - 2] == 0x8D:
            row["relaxation"] = "gotpcrelx-mov-lea"
        elif kind == 41 and body[off - 2:off] == b"\xff\x15" and target[off - 2:off] == b"\x67\xe8":
            row["relaxation"] = "gotpcrelx-call"
        rows.append(row)
    return rows


def check_data(t: Target, window: dict) -> list[dict]:
    """Authenticate target data the reconstructed source depends on."""
    done = []
    for chk in window.get("data_checks", []):
        va = int(chk["va"], 16)
        want = bytes.fromhex(chk["hex"]) if "hex" in chk else chk["text"].encode("utf-8")
        got = t.read(va, len(want))
        if got != want:
            raise AssertionError(f"{window['id']}: target data at {va:#x} is {got.hex()}, expected {want.hex()}")
        done.append({"va": chk["va"], "bytes": len(want), "sha256": sha(got), "what": chk["what"]})
    for chk in window.get("rip_checks", []):
        # A RIP-relative disp32 at body offset `at` must resolve to `va`.
        start = int(window["start"], 16)
        body = t.read(start, int(window["size"]))
        disp = struct.unpack_from("<i", body, chk["at"])[0]
        resolved = start + chk["at"] + 4 + chk.get("trailing", 0) + disp
        if resolved != int(chk["va"], 16):
            raise AssertionError(f"{window['id']}: disp32 at +{chk['at']} resolves to {resolved:#x}, expected {chk['va']}")
        done.append({"rip_at": chk["at"], "va": chk["va"], "what": chk["what"]})
    for chk in window.get("rela_checks", []):
        # A relative relocation at `slot` must point at `va` (vtable slots, record pointers).
        slot, want_va = int(chk["slot"], 16), int(chk["va"], 16)
        if t.rela_addend(slot) != want_va:
            raise AssertionError(f"{window['id']}: .rela.dyn slot {slot:#x} does not name {want_va:#x}")
        done.append({"slot": chk["slot"], "va": chk["va"], "what": chk["what"]})
    return done


def build_records(t: Target) -> tuple[dict, bytes]:
    funcs, version = compile_objects()
    blob = bytearray()
    records = []
    for w in SPEC["windows"]:
        start = int(w["start"], 16)
        end = t.fde_end(start)
        if end - start != w["size"]:
            raise AssertionError(f"{w['id']}: FDE extent {end - start} != spec size {w['size']}")
        target = t.read(start, end - start)
        cands = [f for f in funcs if w["symbol_token"] in f[0]]
        if len(cands) != 1:
            raise AssertionError(f"{w['id']}: {len(cands)} compiled symbols match {w['symbol_token']!r}")
        sym, body, rels = cands[0]
        rec = {
            "id": w["id"], "component": SPEC["component"], "label": w["label"], "symbol": sym,
            "start": start, "end": end, "start_va": hex(start), "end_va": hex(end),
            "target_body_sha256": sha(target), "source_offset": len(blob),
            "source_length": len(body), "source_body_sha256": sha(body),
        }
        if len(body) != len(target):
            if w.get("expect") != "extent-mismatch":
                raise AssertionError(f"{w['id']}: built {len(body)} B != target {len(target)} B")
            rec.update({"status": "unmatched-extent", "relocations": None})
        else:
            rows = reloc_rows(body, target, rels)
            cmp = compare(body, target, rows)
            status = ("raw-equal" if cmp["raw_equal"] else
                      "relocation-qualified" if cmp["relocation_qualified"] else "unmatched")
            if status != w.get("expect", "relocation-qualified"):
                raise AssertionError(f"{w['id']}: status {status}, non-reloc diffs "
                                     f"{cmp['non_relocation_difference_offsets'][:16]}")
            rec.update({
                "status": status, "bytes": cmp["bytes"], "raw_equal_bytes": cmp["raw_equal_bytes"],
                "relocation_bytes": cmp["relocation_bytes"],
                "non_relocation_difference_offsets": cmp["non_relocation_difference_offsets"],
                "relocations": rows,
            })
        rec["data_checks"] = check_data(t, w)
        blob += body
        records.append(rec)
    spans = sorted((r["start"], r["end"]) for r in records)
    for (_, e1), (s2, _) in zip(spans, spans[1:]):
        if e1 > s2:
            raise AssertionError("internal window overlap")
    doc = {
        "schema_version": 1,
        "packet": SPEC["packet"],
        "task": SPEC["task"],
        "component": SPEC["component"],
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256, "size": TARGET_SIZE},
        "build": {**SPEC["build"], "rustc_version": version,
                  "source_sha256": {p: sha((ROOT / p).read_bytes()) for p in SPEC["build"]["sources"]}},
        "bodies": {"path": "bodies.bin", "sha256": sha(bytes(blob)), "bytes": len(blob)},
        "summary": summarize(records),
        "records": records,
    }
    return doc, bytes(blob)


def summarize(records: list[dict]) -> dict:
    aligned = [r for r in records if r["status"] != "unmatched-extent"]
    return {
        "windows": len(records),
        "target_bytes": sum(r["end"] - r["start"] for r in records),
        "raw_equal_windows": sum(r["status"] == "raw-equal" for r in records),
        "relocation_qualified_windows": sum(r["status"] == "relocation-qualified" for r in records),
        "unmatched_windows": sum(r["status"] in ("unmatched", "unmatched-extent") for r in records),
        "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in aligned),
        "relocation_bytes": sum(r["relocation_bytes"] for r in aligned),
    }


def verify(doc: dict, blob: bytes, t: Target, build: bool = True) -> None:
    if doc["target"]["sha256"] != TARGET_SHA256 or doc["packet"] != SPEC["packet"]:
        raise AssertionError("records are bound to another target or packet")
    if sha(blob) != doc["bodies"]["sha256"] or len(blob) != doc["bodies"]["bytes"]:
        raise AssertionError("bodies.bin digest mismatch")
    for path, want in doc["build"]["source_sha256"].items():
        if sha((ROOT / path).read_bytes()) != want:
            raise AssertionError(f"source changed since generation: {path}")
    spec_by_id = {w["id"]: w for w in SPEC["windows"]}
    if [r["id"] for r in doc["records"]] != [w["id"] for w in SPEC["windows"]]:
        raise AssertionError("record list differs from spec")
    for r in doc["records"]:
        w = spec_by_id[r["id"]]
        if r["component"] != SPEC["component"]:
            raise AssertionError(f"{r['id']}: component mismatch")
        if not any(tok in r["symbol"] for tok in SPEC["first_party_symbol_tokens"]):
            raise AssertionError(f"{r['id']}: symbol {r['symbol']} is not from this packet's crates")
        if r["start"] != int(w["start"], 16) or t.fde_end(r["start"]) != r["end"]:
            raise AssertionError(f"{r['id']}: window is not one complete .eh_frame FDE")
        target = t.read(r["start"], r["end"] - r["start"])
        if sha(target) != r["target_body_sha256"]:
            raise AssertionError(f"{r['id']}: target body digest mismatch")
        body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
        if sha(body) != r["source_body_sha256"]:
            raise AssertionError(f"{r['id']}: source body digest mismatch")
        if r["status"] == "unmatched-extent":
            if len(body) == len(target) or r["relocations"] is not None:
                raise AssertionError(f"{r['id']}: extent mismatch record is inconsistent")
        else:
            cmp = compare(body, target, r["relocations"])
            status = ("raw-equal" if cmp["raw_equal"] else
                      "relocation-qualified" if cmp["relocation_qualified"] else "unmatched")
            if (status != r["status"] or cmp["raw_equal_bytes"] != r["raw_equal_bytes"]
                    or cmp["relocation_bytes"] != r["relocation_bytes"]
                    or cmp["non_relocation_difference_offsets"] != r["non_relocation_difference_offsets"]):
                raise AssertionError(f"{r['id']}: recorded comparison does not reproduce")
        if check_data(t, w) != r["data_checks"]:
            raise AssertionError(f"{r['id']}: data checks do not reproduce")
    if summarize(doc["records"]) != doc["summary"]:
        raise AssertionError("summary mismatch")
    if build:
        fresh, fresh_blob = build_records(t)
        if fresh["records"] != doc["records"] or fresh_blob != blob:
            raise AssertionError("live rebuild differs from committed records")


def negative_controls(doc: dict, blob: bytes, t: Target) -> int:
    def rejected(d, b) -> bool:
        try:
            verify(d, b, t, build=False)
        except (AssertionError, ValueError):
            return True
        return False

    count = 0
    bad = copy.deepcopy(doc); bad["target"]["sha256"] = "0" * 64
    count += rejected(bad, blob)
    bad = copy.deepcopy(doc); bad["records"][0]["target_body_sha256"] = "f" * 64
    count += rejected(bad, blob)
    # Flip one non-relocation byte of the first compiled body.
    r0 = doc["records"][0]
    masked = {o + i for row in (r0["relocations"] or []) for o in [row["offset"]] for i in range(4)}
    idx = next(i for i in range(r0["source_length"]) if i not in masked)
    tampered = bytearray(blob); tampered[r0["source_offset"] + idx] ^= 0x01
    bad = copy.deepcopy(doc); bad["bodies"]["sha256"] = sha(bytes(tampered))
    bad["records"][0]["source_body_sha256"] = sha(bytes(tampered[r0["source_offset"]:r0["source_offset"] + r0["source_length"]]))
    count += rejected(bad, bytes(tampered))
    # Shift a window by one byte: no longer an FDE.
    bad = copy.deepcopy(doc); bad["records"][0]["start"] += 1
    count += rejected(bad, blob)
    # Foreign (dependency) symbol attribution.
    bad = copy.deepcopy(doc); bad["records"][0]["symbol"] = "_ZN4core3ptr13drop_in_place17h0000000000000000E"
    count += rejected(bad, blob)
    return count


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--no-build", action="store_true")
    args = ap.parse_args()
    t = Target()
    if args.generate:
        doc, blob = build_records(t)
        BODIES.write_bytes(blob)
        RECORDS.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        lines = []
        for r in doc["records"]:
            body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
            target = t.read(r["start"], r["end"] - r["start"])
            lines += [f"== {r['id']} {r['start_va']}..{r['end_va']} status={r['status']} symbol={r['symbol']}",
                      f"target {target.hex()}", f"built  {body.hex()}"]
            if r["status"] != "unmatched-extent":
                diffs = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
                lines += [f"raw difference offsets ({len(diffs)}): {diffs}",
                          f"relocations: {json.dumps(r['relocations'])}",
                          f"non-relocation difference offsets: {r['non_relocation_difference_offsets']}"]
            else:
                lines += [f"extent: target {len(target)} B, built {len(body)} B; no aligned comparison"]
        (HERE / "comparison.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print("generated", json.dumps(doc["summary"]))
        return 0
    doc = json.loads(RECORDS.read_text(encoding="utf-8"))
    blob = BODIES.read_bytes()
    verify(doc, blob, t, build=not args.no_build)
    if args.self_test:
        n = negative_controls(doc, blob, t)
        if n != 5:
            raise AssertionError(f"only {n}/5 negative controls rejected")
    print("PASS", SPEC["packet"], json.dumps(doc["summary"]),
          "live-rebuild=" + ("no" if args.no_build else "yes"),
          "negative-controls=5/5" if args.self_test else "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
