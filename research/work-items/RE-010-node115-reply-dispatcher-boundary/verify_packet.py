#!/usr/bin/env python3
"""Offline verifier for the RE-010 node #115 reply dispatcher boundary packet.

Never executes target code and never fetches missing artifacts. Authenticates
packet files, enforces frozen not-run/authorization state, and checks pinned
repository evidence, arm evidence, and the registered windows. Where the
checkout holds the pinned ELF, the extent, arm table and call sites are read
from its bytes.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import io
import json
import re
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
TARGET_REL = "artifacts/node/115/hl-node"
FDE_START = 0x36AEC00
FDE_END = 0x36AEF61
FDE_SIZE = 865
FDE_FILE_OFFSET = 57334784
FDE_BODY_SHA256 = "774a96fabe511fc9c1abca5ae3fa893e1e96d6628f5be8116c37c610d32d55a1"
FDE_INSTRUCTIONS = 199
JUMP_TABLE = 0x799DB0
NEXT_TABLE = 0x799DEC
NEXT_TABLE_LEA = 0x36AEF86  # in the following function 0x36aef70..0x36b1562
WORD_15_VA = 0x36AEF5A
CALL_SLOT = 0x64E6420  # filled by the R_X86_64_RELATIVE entry at file offset 0x1492b0
CALL_SLOT_RELA_OFFSET = 0x1492B0
CALLER_COUNT = 12
CALLER_SAMPLES = (0x27048A0, 0x2705280, 0x2C70FE0)
PACKET_FILES = ("README.md", "cases.json", "census.json", "checks.txt", "plan.json", "records.json", "verify_packet.py")
EXPECTED_FIXTURES = 12
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._/-]+)$")
FIXTURE_IDS = (
    "reply-dispatch-01-fde-switch-boundary",
    "reply-dispatch-02-word15-out-of-range-tag",
    "reply-dispatch-03-caller-census-and-split-clearance",
    "reply-dispatch-04-success-converter-abi-signature",
    "reply-dispatch-05-tag2-and-tag7-fixed20",
    "reply-dispatch-06-tag3-and-tag12-fixed24",
    "reply-dispatch-07-tag4-nested-result-word",
    "reply-dispatch-08-tag5-nested-unit-and-tag11-copy32",
    "reply-dispatch-09-tag6-tag8-tag9-copy8",
    "reply-dispatch-10-tag10-tag13-tag14-scalars",
    "reply-dispatch-11-nested-error-propagation",
    "reply-dispatch-12-downstream-writer-handoff",
)
SUCCESS_ARMS = (
    (0, "0x36aed8e", "vec_0x70_via_0x3d72170"),
    (1, "0x36aed20", "vec_0x70_via_0x3d72990"),
    (2, "0x36aec40", "copy_20_at_1"),
    (3, "0x36aec2f", "copy_24_at_8"),
    (4, "0x36aed6e", "nested_result_word_at_0x18"),
    (5, "0x36aedf1", "nested_result_unit"),
    (6, "0x36aec22", "copy_8_at_8"),
    (7, "0x36aec40", "copy_20_at_1"),
    (8, "0x36aec22", "copy_8_at_8"),
    (9, "0x36aec22", "copy_8_at_8"),
    (10, "0x36aed14", "copy_1_at_1"),
    (11, "0x36aeddc", "copy_32_at_1"),
    (12, "0x36aec2f", "copy_24_at_8"),
    (13, "0x36aec53", "datetime_millis_and_copy_16_at_8"),
    (14, "0x36aef1f", "tag_only"),
)
EXPECTED_RE010_REFS = (
    "RE-010-node115-action-error-replies", "RE-010-node115-action-wire-mapped-inventory",
    "RE-010-node115-action-wire-owned-inventory", "RE-010-node115-end-block-caller",
    "RE-010-node115-exchange-transitions", "RE-010-node115-order-cancel-replies",
    "RE-010-node115-part-action-dispatch-11-proof", "RE-010-node115-router-callers",
    "RE-010-node115-stream-action-caller", "RE-010-node115-stream-router-caller",
)
EXPECTED_OTHER_REFS = (
    "RE-001-node115-evm-broadcaster", "RE-001-node115-evm-pool-insert", "RE-001-node115-evm-pool-prune",
    "RE-001-node115-evm-pool-queue", "RE-001-node115-evm-pool-replace", "RE-001-node115-fde-residual-ledger",
    "RE-001-node115-fde-residual-ledger-s3", "RE-001-node115-l1-margin-closure", "RE-001-node115-l1-ownership",
    "RE-001-node115-l1-size-readers", "RE-001-node115-l1-tracker-drop", "RE-001-node115-seven-component-closure",
    "RE-001-node115-staking-validator-set-json", "RE-001-node115-vault-weight-update", "RE-001-owner-tail-phases-115",
    "RE-001-skiplist-holder-115", "RE-001-skiplist-rep-factory-115", "RE-002-node115-alloc-call-closure",
    "RE-002-node115-alloc-reference-inventory", "RE-009-node115-abci-batch-fold", "RE-009-node115-abci-checkpoint-execution",
    "RE-009-node115-abci-hash-batch-identity", "RE-009-node115-abci-pending-receipts", "RE-017-abci-item-prep-115",
    "RE-017-abci-postblock-keys-115",
)
EXPECTED_EVIDENCE_PATHS = (
    "docs/TASKS.md", "docs/PROGRESS.md", "research/byte-windows.json",
    "research/work-items/RE-010-node115-action-error-replies/README.md",
    "research/work-items/RE-010-node115-action-error-replies/success-arms.tsv",
    "research/work-items/RE-010-node115-order-cancel-replies/README.md",
    "research/work-items/RE-010-node115-router-callers/records.json",
    "research/work-items/RE-001-node115-fde-residual-ledger/residual.tsv",
    "research/work-items/RE-010-node115-action-wire-mapped-inventory/inventory.tsv",
    "research/work-items/RE-001-node115-seven-component-closure/members.tsv",
    "research/work-items/RE-010-node115-action-wire-owned-inventory/candidates.tsv",
    "research/work-items/RE-010-node115-router-callers/README.md",
    "research/work-items/RE-010-node115-end-block-caller/README.md",
    "research/work-items/RE-010-node115-stream-action-caller/README.md",
)
# Regenerated by `make catalogue`, by every registration or by its own packet: census.json
# pins these as the blobs of the census commit, not as the live files.
CANDIDATES = "research/work-items/RE-010-node115-action-wire-owned-inventory/candidates.tsv"
SNAPSHOT_EVIDENCE_PATHS = ("docs/PROGRESS.md", "research/byte-windows.json", CANDIDATES)


class VerificationError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path) -> dict:
    require(path.is_file(), f"missing required file: {path.name}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise VerificationError(f"invalid JSON in {path.name}: {exc}") from exc
    require(isinstance(data, dict), f"{path.name} must contain a JSON object")
    return data


def verify_manifest(packet_dir: Path) -> dict[str, str]:
    manifest_path = packet_dir / "MANIFEST.sha256"
    require(manifest_path.is_file(), "missing MANIFEST.sha256")
    try:
        lines = manifest_path.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise VerificationError(f"MANIFEST.sha256 is not UTF-8: {exc}") from exc
    entries = []
    for number, line in enumerate(lines, 1):
        match = MANIFEST_RE.fullmatch(line)
        require(match is not None, f"MANIFEST.sha256 line {number} is malformed")
        digest, rel = match.group(1), match.group(2)
        require(not rel.startswith("/"), f"absolute path in manifest: {rel}")
        require(".." not in Path(rel).parts, f"path traversal in manifest: {rel}")
        entries.append((rel, digest))
    rels = [rel for rel, _ in entries]
    require(len(rels) == len(set(rels)), "duplicate entries in MANIFEST.sha256")
    require(rels == sorted(rels), "MANIFEST.sha256 entries must be sorted")
    require(tuple(rels) == PACKET_FILES, "MANIFEST.sha256 must list exactly the 7 packet files")
    for rel, expected in entries:
        path = packet_dir / rel
        require(path.is_file(), f"manifest file missing: {rel}")
        actual = sha256_file(path)
        require(actual == expected, f"manifest digest mismatch for {rel}: expected {expected}, got {actual}")
    return dict(entries)


def inspect_artifact(path: Path) -> dict:
    if not path.exists():
        return {"available": False, "kind": "absent"}
    require(path.is_file(), f"artifact path is not a regular file: {path}")
    size = path.stat().st_size
    with path.open("rb") as handle:
        head = handle.read(256)
    if head.startswith(b"\x7fELF"):
        digest = sha256_file(path)
        require(size == TARGET_SIZE and digest == TARGET_SHA256,
                "ELF artifact rejected: digest/size does not match the pinned node #115 target")
        return {"available": True, "kind": "elf", "sha256": digest, "size_bytes": size}
    try:
        text = path.read_text(encoding="ascii")
    except UnicodeDecodeError as exc:
        raise VerificationError("artifact rejected: neither pinned ELF nor Git LFS pointer") from exc
    lines = text.splitlines()
    require(len(lines) == 3 and lines[0] == "version https://git-lfs.github.com/spec/v1"
            and lines[1].startswith("oid sha256:") and lines[2].startswith("size "),
            "artifact rejected: bytes are neither a pinned Git LFS pointer nor the pinned target ELF")
    oid = lines[1].split(":", 1)[1]
    try:
        declared_size = int(lines[2].split(" ", 1)[1])
    except ValueError as exc:
        raise VerificationError("artifact rejected: malformed LFS pointer size") from exc
    require(oid == TARGET_SHA256 and declared_size == TARGET_SIZE,
            "Git LFS pointer rejected: oid/size does not match the pinned node #115 target")
    return {"available": False, "kind": "git_lfs_pointer", "sha256": sha256_file(path),
            "size_bytes": size, "lfs_oid_sha256": oid, "lfs_declared_size_bytes": declared_size}


def verify_target_bytes(data: bytes) -> dict:
    """Re-derive the recorded extent, arm table and call sites from the pinned ELF."""
    loads, header = [], None
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    for index in range(struct.unpack_from("<H", data, 0x38)[0]):
        kind, flags, offset, va, _, size = struct.unpack_from("<IIQQQQ", data, phoff + 56 * index)
        if kind == 1:
            loads.append((va, offset, size, flags))
        elif kind == 0x6474E550:
            header = va, offset

    def file_offset(va: int) -> int:
        return next(offset + va - start for start, offset, size, _ in loads if start <= va < start + size)

    require(header is not None and data[header[1]:header[1] + 4] == b"\x01\x1b\x03\x3b",
            "unexpected .eh_frame_hdr encoding")
    base, table = header[0], header[1] + 12
    count = struct.unpack_from("<I", data, table - 4)[0]
    fdes = [(base + start, base + record)
            for start, record in struct.iter_unpack("<ii", data[table:table + 8 * count])]
    record = dict(fdes).get(FDE_START)
    require(record is not None, "no FDE starts at 0x36aec00")
    require(struct.unpack_from("<I", data, file_offset(record) + 12)[0] == FDE_SIZE,
            "FDE range at 0x36aec00 is not 865 bytes")
    body = data[FDE_FILE_OFFSET:FDE_FILE_OFFSET + FDE_SIZE]
    require(file_offset(FDE_START) == FDE_FILE_OFFSET
            and hashlib.sha256(body).hexdigest() == FDE_BODY_SHA256, "FDE body bytes changed")
    # movzx ebx, byte [rsi]; movzx eax, bl; lea rcx, [rip+table]; movsxd rax, [rcx+rax*4]
    require(body[0x0C:0x15] == bytes.fromhex("0fb61e0fb6c3488d0d") and body[0x19:0x1D] == bytes.fromhex("48630481")
            and FDE_START + 0x19 + struct.unpack_from("<i", body, 0x15)[0] == JUMP_TABLE
            and body[0x31F:0x321] == b"\x88\x1f", "tag load, table base or tag store changed")
    words = struct.unpack_from("<15i", data, file_offset(JUMP_TABLE))
    for (tag, arm, _), word in zip(SUCCESS_ARMS, words, strict=True):
        require(JUMP_TABLE + word == int(arm, 16), f"table word {tag} does not reach {arm}")
    lea = data[file_offset(NEXT_TABLE_LEA):file_offset(NEXT_TABLE_LEA) + 7]
    require(NEXT_TABLE == JUMP_TABLE + 4 * len(words) and lea[:2] == b"\x48\x8d" and lea[2] & 0xC7 == 5
            and NEXT_TABLE_LEA + 7 + struct.unpack_from("<i", lea, 3)[0] == NEXT_TABLE,
            "0x799dec is not the next function's table")
    require(JUMP_TABLE + struct.unpack_from("<i", data, file_offset(NEXT_TABLE))[0] == WORD_15_VA
            and body[WORD_15_VA - FDE_START - 4] == 0xE8, "word 15 is not the last byte of the call at 0x36aef56")
    require(data[CALL_SLOT_RELA_OFFSET:CALL_SLOT_RELA_OFFSET + 24]
            == struct.pack("<QQq", CALL_SLOT, 8, FDE_START), "slot 0x64e6420 does not hold 0x36aec00")
    starts = [start for start, _ in fdes]
    callers = {}
    for start, offset, size, flags in loads:
        if not flags & 1:
            continue
        at = data.find(b"\xff\x15", offset, offset + size)  # call qword [rip+disp32]
        while at >= 0:
            site = start + at - offset
            if site + 6 + struct.unpack_from("<i", data, at + 2)[0] == CALL_SLOT:
                callers[site] = starts[bisect.bisect_right(starts, site) - 1]
            at = data.find(b"\xff\x15", at + 1, offset + size)
    require(len(callers) == CALLER_COUNT and set(CALLER_SAMPLES) <= set(callers.values()),
            f"{len(callers)} call sites reach slot 0x64e6420, not the 12 recorded callers")
    return {"fde_extent": [FDE_START, FDE_END], "arms": len(words), "call_sites": callers}


def snapshot_blob(repo_root: Path, commit: str, rel: str) -> bytes | None:
    """The committed bytes of rel at commit, or None when history is absent (shallow clone)."""
    try:
        done = subprocess.run(["git", "-C", str(repo_root), "cat-file", "blob", f"{commit}:{rel}"],
                              capture_output=True, check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def snapshot_shards(repo_root: Path, commit: str) -> list[list[dict]] | None:
    """Window lists of every registry shard at commit, or None when history is absent."""
    try:
        done = subprocess.run(["git", "-C", str(repo_root), "archive", "--format=tar", commit,
                               "research/byte-windows"], capture_output=True, check=False, timeout=300)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    with tarfile.open(fileobj=io.BytesIO(done.stdout)) as archive:
        return [json.loads(archive.extractfile(member).read())["windows"]
                for member in archive.getmembers() if member.name.endswith(".json")]


def on_fde(window: dict) -> bool:
    return window.get("start", -1) < FDE_END and FDE_START < window.get("end", -1)


def verify_window_snapshot(census: dict, index: bytes, shards: list[list[dict]]) -> None:
    main = json.loads(index)["windows"]
    registered = census["registered_window_census"]
    observed = {"main_windows": len(main), "shard_files": len(shards),
                "shard_windows": sum(len(windows) for windows in shards),
                "registry_overlaps_for_36aec00": sum(on_fde(w) for windows in [main, *shards] for w in windows)}
    for key, value in observed.items():
        require(registered.get(key) == value,
                f"registered-window census mismatch for {key}: {registered.get(key)} != {value}")


def verify_live_windows(repo_root: Path) -> tuple[int, int]:
    """Later registrations may cover the dispatcher, but only at the extent recorded here."""
    files = [repo_root / "research/byte-windows.json"]
    files.extend(sorted((repo_root / "research/byte-windows").glob("*.json")))
    covering = 0
    for path in files:
        require(path.is_file(), f"registered byte-window file missing: {path}")
        for window in json.loads(path.read_text(encoding="utf-8"))["windows"]:
            if on_fde(window):
                require((window["start"], window["end"]) == (FDE_START, FDE_END),
                        f"registered window {window.get('id')} contradicts the FDE 0x36aec00..0x36aef61")
                covering += 1
    return len(files), covering


def verify_progress(census: dict, snapshot: bytes) -> None:
    lines = snapshot.decode("utf-8", errors="replace").splitlines()
    rows = [line for line in lines if line.startswith("| [")]
    re010 = [line for line in rows if "RE-010" in line]
    actual = {
        "all_rows_total": len(rows), "re010_rows_total": len(re010),
        "re010_rows_0x36aec00": sum("36aec00" in line.lower() for line in re010),
        "all_rows_0x36aec00": sum("36aec00" in line.lower() for line in rows),
        "re010_rows_reply": sum("reply" in line.lower() for line in re010),
        "re010_rows_dispatcher": sum("dispatcher" in line.lower() for line in re010),
        "re010_rows_success_converter": sum("success converter" in line.lower() for line in re010),
        "re010_rows_reply_dispatcher": sum("reply dispatcher" in line.lower() for line in re010),
    }
    progress = census["progress_census"]
    for key, value in actual.items():
        require(progress.get(key) == value, f"progress census mismatch for {key}: {progress.get(key)} != {value}")
    require(actual["re010_rows_0x36aec00"] == 0 and actual["all_rows_0x36aec00"] == 0,
            "progress census must record zero rows naming 0x36aec00")


def verify_candidates(text: str, required: bool) -> None:
    row = next((line.split("\t") for line in text.splitlines()[1:]
                if line.lower().startswith("0x36aec00\t")), None)
    require(row is not None or not required, "action-wire owned inventory lacks 0x36aec00")
    require(row is None or (int(row[1], 16) == FDE_END and int(row[2]) == FDE_SIZE and row[6] == "12"),
            "action-wire owned inventory caller count mismatch")


def verify_evidence_rows(repo_root: Path) -> None:
    residual = repo_root / "research/work-items/RE-001-node115-fde-residual-ledger/residual.tsv"
    row = next((line.split("\t") for line in residual.read_text(encoding="utf-8").splitlines()
                if line.lower().startswith("0x36aec00\t")), None)
    require(row is not None and int(row[1], 16) == FDE_END and int(row[2]) == FDE_SIZE,
            "residual.tsv row does not reconcile 0x36aec00 size/end")
    mapped = repo_root / "research/work-items/RE-010-node115-action-wire-mapped-inventory/inventory.tsv"
    row = next((line.split("\t") for line in mapped.read_text(encoding="utf-8").splitlines()[1:]
                if line.lower().startswith("0x36aec00\t")), None)
    require(row is not None and int(row[1], 16) == FDE_END and int(row[2]) == FDE_SIZE
            and row[8] == "action_wire_bracketed_uncompared_fde",
            "action-wire mapped inventory row does not reconcile 0x36aec00")
    # Its packet drops a row once the function is registered; a row that is still there must agree.
    verify_candidates((repo_root / CANDIDATES).read_text(encoding="utf-8"), required=False)
    members = repo_root / "research/work-items/RE-001-node115-seven-component-closure/members.tsv"
    lines = members.read_text(encoding="utf-8").splitlines()
    header = lines[0].split("\t")
    row = next((dict(zip(header, line.split("\t"))) for line in lines[1:]
                if line.lower().startswith("0x36aec00\t")), None)
    require(row is not None and int(row["end"], 16) == FDE_END and row["referrers"] == "12"
            and row["caller_owners"] == "action-dispatch,dep/rust-alloc,exchange"
            and row["sample"] == "0x27048a0,0x2705280,0x2c70fe0",
            "seven-component closure row does not reconcile 0x36aec00 callers")
    records = load_json(repo_root / "research/work-items/RE-010-node115-router-callers/records.json")
    fde = next((item for item in records["fdes"] if item["start"] == "0x36aec00"), None)
    require(fde is not None and fde["end"] == "0x36aef61" and fde["offset"] == FDE_FILE_OFFSET
            and fde["size"] == FDE_SIZE and fde["sha256"] == FDE_BODY_SHA256
            and fde["instructions"] == FDE_INSTRUCTIONS,
            "router-callers records FDE row mismatch for 0x36aec00")
    arms = repo_root / "research/work-items/RE-010-node115-action-error-replies/success-arms.tsv"
    expected = "tag\tarm_va\tshape\n" + "".join(
        f"{tag}\t{arm}\t{shape}\n" for tag, arm, shape in SUCCESS_ARMS)
    require(arms.read_text(encoding="utf-8") == expected, "success-arms.tsv differs from pinned arm map")
    readme = (repo_root / "research/work-items/RE-010-node115-action-error-replies/README.md").read_text(encoding="utf-8")
    for token in ("0x799db0", "0x799dec", "0x36aef5a", "tag 15 has no arm", "0x31f", "0x3d57b80", "movzx edx, dl"):
        require(token in readme, f"action-error README lacks anchor {token}")
    end_block = (repo_root / "research/work-items/RE-010-node115-end-block-caller/README.md").read_text(encoding="utf-8")
    stream = (repo_root / "research/work-items/RE-010-node115-stream-action-caller/README.md").read_text(encoding="utf-8")
    require("takes the success value by reference" in end_block, "end-block ABI observation missing")
    require("takes the whole result by value" in stream, "stream-action ABI observation missing")
    tasks = (repo_root / "docs/TASKS.md").read_text(encoding="utf-8")
    require("| RE-010 | P2 | Exchange handlers |" in tasks, "docs/TASKS.md lacks RE-010 row")


def verify_repo_evidence(repo_root: Path, census: dict) -> dict:
    evidence_files = census["evidence_files"]
    require(tuple(item["path"] for item in evidence_files) == EXPECTED_EVIDENCE_PATHS,
            "census evidence path list/order mismatch")
    commit = census["generated_from_commit"]
    live_checked = snapshots = 0
    blobs = {}
    for item in evidence_files:
        path = repo_root / item["path"]
        require(path.is_file(), f"repo evidence file missing: {item['path']}")
        if item["path"] in SNAPSHOT_EVIDENCE_PATHS:
            require(item.get("snapshot_commit") == commit,
                    f"snapshot evidence {item['path']} must name the census commit")
            snapshots += 1
            blob = snapshot_blob(repo_root, commit, item["path"])
            if blob is not None:
                require(hashlib.sha256(blob).hexdigest() == item["sha256"] and len(blob) == item["bytes"],
                        f"snapshot evidence hash mismatch for {item['path']} at {commit}")
                blobs[item["path"]] = blob
            continue
        require("snapshot_commit" not in item, f"live evidence {item['path']} cannot be a snapshot")
        actual = sha256_file(path)
        require(actual == item["sha256"],
                f"repo evidence hash mismatch for {item['path']}: expected {item['sha256']}, got {actual}")
        require(path.stat().st_size == item["bytes"],
                f"repo evidence byte size mismatch for {item['path']}")
        live_checked += 1
    require(snapshots == len(SNAPSHOT_EVIDENCE_PATHS), "census must pin the regenerated files as snapshots")
    if len(blobs) == snapshots:
        verify_progress(census, blobs["docs/PROGRESS.md"])
        verify_candidates(blobs[CANDIDATES].decode("utf-8"), required=True)
        shards = snapshot_shards(repo_root, commit)
        require(shards is not None, f"registry shards of census commit {commit} are unreadable")
        verify_window_snapshot(census, blobs["research/byte-windows.json"], shards)
    verify_evidence_rows(repo_root)
    registry_files, covering = verify_live_windows(repo_root)
    return {"evidence_files_checked": live_checked, "snapshot_evidence_files": snapshots,
            "snapshot_evidence_verified": len(blobs),
            "byte_window_files_checked": registry_files, "registered_windows_on_fde": covering}


def verify_packet(packet_dir: Path, repo_root: Path | None = None) -> dict:
    packet_dir = packet_dir.resolve()
    require(packet_dir.is_dir(), f"packet directory missing: {packet_dir}")
    manifest = verify_manifest(packet_dir)
    plan = load_json(packet_dir / "plan.json")
    census = load_json(packet_dir / "census.json")
    cases = load_json(packet_dir / "cases.json")
    records = load_json(packet_dir / "records.json")
    readme = (packet_dir / "README.md").read_text(encoding="utf-8")
    checks = (packet_dir / "checks.txt").read_text(encoding="utf-8")
    require("RE-010" in readme and TARGET_SHA256 in readme, "README must pin RE-010 and target digest")
    require("0x36aec00" in readme and "0x36aef61" in readme, "README must pin the FDE range")
    require("not_run" in readme and "not_authorized" in readme,
            "README must state not-run/authorization boundaries")
    require("MANIFEST.sha256" in checks and "mutation" in checks.lower(),
            "checks.txt must record manifest/mutation controls")
    require(plan.get("schema") == "re010-reply-dispatcher-plan-v1", "wrong plan schema")
    require(plan.get("task_id") == "RE-010" and plan.get("component_id") == "action-dispatch", "plan task/component mismatch")
    require(plan["target"].get("sha256") == TARGET_SHA256, "plan target digest mismatch")
    require(plan["target"].get("size_bytes") == TARGET_SIZE, "plan target size mismatch")
    require(plan["claim_status"].get("target_behavior") == "unresolved_not_run",
            "plan target behavior must be unresolved_not_run")
    boundary = plan["function_boundary"]
    require(boundary.get("fde_start") == "0x36aec00" and boundary.get("fde_end_exclusive") == "0x36aef61",
            "plan FDE boundary mismatch")
    require(boundary.get("size_bytes") == FDE_SIZE and boundary.get("fde_body_sha256") == FDE_BODY_SHA256,
            "plan FDE size/hash mismatch")
    require(boundary.get("file_offset") == str(FDE_FILE_OFFSET) and boundary.get("instruction_count") == FDE_INSTRUCTIONS,
            "plan FDE offset/instruction count mismatch")
    require(boundary.get("jump_table") == "0x799db0" and boundary.get("jump_table_words") == 15
            and boundary.get("next_table") == hex(NEXT_TABLE)
            and boundary.get("word_15_landing_va") == hex(WORD_15_VA) and boundary.get("tag_store_va") == "0x36aef1f",
            "plan switch boundary mismatch")
    require(boundary.get("direct_caller_count") == 12
            and tuple(boundary.get("first_level_caller_samples", [])) == ("0x27048a0", "0x2705280", "0x2c70fe0")
            and boundary.get("nested_error_copy") == "0x46de430" and boundary.get("nested_error_drop") == "0x3d57b80",
            "plan caller/nested-error boundary mismatch")
    require(boundary.get("success_arm_count") == 15
            and tuple(boundary.get("unresolved_success_tags", [])) == (3, 4, 6, 12, 13)
            and boundary.get("caller_abi_status") == "unresolved_by_value_vs_by_reference",
            "plan arm/ABI status mismatch")
    auth = plan["authorization"]
    require(auth.get("target_execution") == "not_authorized", "target execution must remain not_authorized")
    require(auth.get("execution_approval_required") is True, "execution approval must be required")
    require(auth.get("target_artifact_hydration") == "not_done", "artifact hydration must remain not_done")
    require(auth.get("github_issues_comments_or_prs") == "none", "GitHub actions must remain none")
    require(auth.get("gate_effect") == "none", "gate effect must remain none")
    require(tuple(plan.get("fixture_ids", [])) == FIXTURE_IDS, "plan fixture_ids mismatch")
    require(cases.get("schema") == "re010-reply-dispatcher-cases-v1", "wrong cases schema")
    require(cases.get("target_sha256") == TARGET_SHA256, "cases target digest mismatch")
    require(cases.get("status") == "frozen_not_run", "cases status must remain frozen_not_run")
    require(cases.get("executed_count") == 0, "cases executed_count must be 0")
    require(cases.get("not_run_count") == EXPECTED_FIXTURES, "cases not_run_count mismatch")
    case_list = cases.get("cases", [])
    require(len(case_list) == EXPECTED_FIXTURES, "cases must contain exactly 12 fixtures")
    require(tuple(case.get("id") for case in case_list) == FIXTURE_IDS, "case IDs/order mismatch")
    for case in case_list:
        require(case.get("status") == "not_run", f"case not frozen not_run: {case.get('id')}")
        require(isinstance(case.get("question"), str) and case["question"].strip(), f"missing question: {case.get('id')}")
        require(case.get("inputs_to_construct"), f"missing constructed inputs: {case.get('id')}")
        require(case.get("observation_fields"), f"missing observation fields: {case.get('id')}")
    require(records.get("schema") == "re010-reply-dispatcher-records-v1", "wrong records schema")
    require(records.get("claim_status") == "unresolved_not_run", "records claim_status must remain unresolved_not_run")
    target = records["target"]
    require(target.get("expected_sha256") == TARGET_SHA256, "records target digest mismatch")
    require(target.get("expected_size_bytes") == TARGET_SIZE, "records target size mismatch")
    require(target.get("available") is False, "records target availability must remain false")
    artifact_obs = records["artifact_observation"]
    require(artifact_obs.get("kind") == "git_lfs_pointer" and artifact_obs.get("hydrated") is False,
            "records artifact must remain pinned LFS pointer observation")
    require(artifact_obs.get("target_execution_performed") is False, "records must state no target execution")
    require(artifact_obs.get("lfs_oid_sha256") == TARGET_SHA256, "records LFS oid mismatch")
    obs = records["static_observations"]
    fde = obs["fde"]
    require(fde.get("start") == "0x36aec00" and fde.get("end") == "0x36aef61"
            and fde.get("size_bytes") == FDE_SIZE and fde.get("file_offset") == FDE_FILE_OFFSET
            and fde.get("body_sha256") == FDE_BODY_SHA256 and fde.get("instructions") == FDE_INSTRUCTIONS,
            "records static FDE observation mismatch")
    require(fde.get("jump_table") == "0x799db0" and fde.get("jump_table_words") == 15
            and fde.get("next_table") == hex(NEXT_TABLE)
            and fde.get("word_15_landing") == hex(WORD_15_VA) and fde.get("tag_store_va") == "0x36aef1f"
            and fde.get("tag_store_offset") == "0x31f" and fde.get("direct_caller_count") == 12,
            "records static dispatch/caller observation mismatch")
    arms = tuple((item.get("tag"), item.get("arm_va"), item.get("shape")) for item in obs.get("success_arms", []))
    require(arms == SUCCESS_ARMS, "records success arm table mismatch")
    require(tuple(obs.get("unresolved_success_tags", [])) == (3, 4, 6, 12, 13),
            "records unresolved success tags mismatch")
    abi = obs.get("caller_abi_conflict", {})
    require(abi.get("resolved") is False and abi.get("end_block_caller_0x2c71250_observation") == "by_reference"
            and abi.get("stream_action_caller_0x27048a0_observation") == "by_value",
            "records caller ABI conflict mismatch")
    summary = records["summary"]
    require(summary.get("total") == EXPECTED_FIXTURES and summary.get("not_run") == EXPECTED_FIXTURES
            and summary.get("passed") == 0 and summary.get("failed") == 0
            and summary.get("blocked") == EXPECTED_FIXTURES and summary.get("gate_effect") == "none",
            "records summary mismatch")
    record_list = records.get("records", [])
    require(len(record_list) == EXPECTED_FIXTURES, "records must contain exactly 12 entries")
    require(tuple(item.get("id") for item in record_list) == FIXTURE_IDS, "record IDs/order mismatch")
    for item in record_list:
        require(item.get("status") == "not_run", f"record not not_run: {item.get('id')}")
        require(item.get("outputs") == [], f"record has prohibited outputs: {item.get('id')}")
        require(item.get("observations") == [], f"record has prohibited observations: {item.get('id')}")
        require(bool(item.get("blocker")), f"record missing blocker: {item.get('id')}")
    require(census.get("schema") == "re010-reply-dispatcher-census-v1", "wrong census schema")
    require(census.get("target_sha256") == TARGET_SHA256, "census target digest mismatch")
    task_queue = census["task_queue"]
    require(task_queue.get("id") == "RE-010" and task_queue.get("priority") == "P2", "census task queue mismatch")
    progress = census["progress_census"]
    require(progress.get("re010_rows_total") == 7510 and progress.get("all_rows_total") == 143983,
            "census row totals mismatch")
    require(progress.get("re010_rows_0x36aec00") == 0 and progress.get("all_rows_0x36aec00") == 0,
            "census must record zero rows naming 0x36aec00")
    require(progress.get("re010_rows_reply") == 2 and progress.get("re010_rows_dispatcher") == 6
            and progress.get("re010_rows_success_converter") == 0 and progress.get("re010_rows_reply_dispatcher") == 0,
            "census reply/dispatcher row counts mismatch")
    require(SHA_RE.fullmatch(str(progress.get("source_sha256", ""))) is not None, "census bad progress hash")
    work = census["work_item_census"]
    require(work.get("re010_work_item_dirs_total") == 892, "census work-item total mismatch")
    require(tuple(work.get("re010_dirs_referencing_0x36aec00", [])) == EXPECTED_RE010_REFS,
            "census RE-010 0x36aec00 dir list mismatch")
    require(tuple(work.get("other_queue_dirs_referencing_0x36aec00", [])) == EXPECTED_OTHER_REFS,
            "census other-queue 0x36aec00 dir list mismatch")
    require(work.get("re010_files_referencing_0x36aec00") == 21
            and work.get("all_queue_files_referencing_0x36aec00") == 52,
            "census 0x36aec00 file counts mismatch")
    require(work.get("dirs_with_dedicated_36aec00_packet") == 0, "census dedicated-packet count must be zero")
    require(len(work.get("nearest_items", {})) == 7, "census nearest_items count mismatch")
    registered = census["registered_window_census"]
    require(registered.get("main_windows") == 5089 and registered.get("shard_files") == 362
            and registered.get("shard_windows") == 122284
            and registered.get("registry_overlaps_for_36aec00") == 0
            and registered.get("registered_window_for_36aec00") is False,
            "census registered-window data mismatch")
    overlaps = census["overlap_checks"]
    require(overlaps.get("new_packet_path_preexisted") is False, "census must record new packet path")
    require(overlaps.get("open_prs_overlapping_this_packet") == 0, "census records overlap with open PRs")
    require(overlaps.get("open_prs_at_census") == 2 and tuple(overlaps.get("open_prs_checked", [])) == (12249, 12250),
            "census open PR count mismatch")
    require(overlaps.get("local_branch_overlap") == 0, "census local branch overlap mismatch")
    require(overlaps.get("github_actions_performed") == [], "census records GitHub actions")
    evidence = census.get("evidence_files", [])
    require(len(evidence) == len(EXPECTED_EVIDENCE_PATHS), "census must pin 14 evidence files")
    for item in evidence:
        require(isinstance(item.get("path"), str) and item["path"], "evidence path missing")
        require(SHA_RE.fullmatch(str(item.get("sha256", ""))) is not None, f"bad evidence hash: {item['path']}")
        require(isinstance(item.get("bytes"), int) and item["bytes"] > 0, f"bad evidence size: {item['path']}")
    result = {"ok": True, "packet": str(packet_dir), "manifest_entries": len(manifest),
              "fixtures": EXPECTED_FIXTURES, "not_run": EXPECTED_FIXTURES,
              "target_sha256": TARGET_SHA256, "target_state": "not_run", "execution_authorized": False}
    if repo_root is not None:
        repo_root = repo_root.resolve()
        result.update(verify_repo_evidence(repo_root, census))
        # records.json describes the authoring checkout (an LFS pointer). A checkout that
        # fetched LFS (CI) holds the target ELF instead; inspect_artifact has authenticated
        # it by size and SHA-256. Neither state runs the target.
        artifact = inspect_artifact(repo_root / TARGET_REL)
        require(artifact.get("kind") in ("git_lfs_pointer", "elf"),
                "artifact state does not match frozen not-run records")
        if artifact["kind"] == "git_lfs_pointer":
            require(artifact.get("sha256") == artifact_obs.get("pointer_sha256")
                    and artifact.get("size_bytes") == artifact_obs.get("size_bytes"),
                    "artifact pointer observation does not match records")
        else:
            result["target_bytes"] = verify_target_bytes((repo_root / TARGET_REL).read_bytes())
        result["artifact_kind"] = artifact["kind"]
        result["artifact_available"] = artifact["available"]
    else:
        result["repo_evidence_verified"] = False
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--repo-root", type=Path, default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    packet_dir = args.packet.resolve()
    repo_root = args.repo_root
    if repo_root is None:
        candidate = packet_dir.parents[2] if len(packet_dir.parents) > 2 else None
        if candidate is not None and (candidate / "docs/TASKS.md").is_file():
            repo_root = candidate
    try:
        result = verify_packet(packet_dir, repo_root)
    except VerificationError as exc:
        print(f"verify_packet error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print("verify_packet ok=true "
              f"manifest_entries={result['manifest_entries']} fixtures={result['fixtures']} "
              f"not_run={result['not_run']} target_state={result['target_state']} "
              f"execution_authorized={str(result['execution_authorized']).lower()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
