#!/usr/bin/env python3
"""Rebuild and compare 4 node #115 EVM functions (RE-011 agy-evm-b1)."""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# (window_id, label, start_va, end_va, symbol_pattern)
BODIES = (
    (
        "node115-agy-evm-local-mark-px-38d2790",
        "HyperEVM Book::local_mark_px (BBO SideMap filter_map collect + push last_trade_px + median fallback) (0x38d2790)",
        0x38D2790,
        0x38D2878,
        r"10agy_evm_b113local_mark_px17h",
    ),
    (
        "node115-agy-evm-inspector-log-hook-5adf700",
        "HyperEVM revm-inspector Inspector::log hook (handler.rs:296:51, opcode guard + last log clone/drop) (0x5adf700)",
        0x5ADF700,
        0x5ADF8AC,
        r"10agy_evm_b118inspector_log_hook17h",
    ),
    (
        "node115-agy-evm-eip1559-rmp-result-drop-3033dc0",
        "HyperEVM core::ptr::drop_in_place::<Result<TxEip1559Wire, rmp_serde::decode::Error>> (0x3033dc0)",
        0x3033DC0,
        0x3033ED1,
        r"drop_in_place\$LT\$core\.\.result\.\.Result\$LT\$agy_evm_b1\.\.TxEip1559Wire",
    ),
    (
        "node115-agy-evm-eip2930-rmp-result-drop-3033ee0",
        "HyperEVM core::ptr::drop_in_place::<Result<TxEip2930Wire, rmp_serde::decode::Error>> (0x3033ee0)",
        0x3033EE0,
        0x3033FE1,
        r"drop_in_place\$LT\$core\.\.result\.\.Result\$LT\$agy_evm_b1\.\.TxEip2930Wire",
    ),
)

INSPECTOR_LOCATION_VA = 0x64BC5E8
INSPECTOR_LOCATION_EXPECTED = (
    "/home/ubuntu/hl/code_Mainnet/z_vendor/revm-inspector/src/handler.rs",
    296,
    51,
)

CONTROLS = (
    "flipped_byte_rejected",
    "truncated_body_rejected",
    "shifted_target_rejected",
    "missing_relocation_rejected",
    "split_operand_binding_rejected",
    "wrong_location_rejected",
    "wrong_target_digest_rejected",
)


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data: bytes):
        require(digest(data) == TARGET_SHA, "Target digest differs")
        self.data = data
        self.sections = sections(data)
        self.by_name = {s["name"]: s for s in self.sections}
        rd = self.by_name[".rela.dyn"]
        self.relative = {}
        for at in range(rd["offset"], rd["offset"] + rd["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", data, at)
            if (info & 0xFFFFFFFF) == 8:
                self.relative[slot] = addend
        text = self.by_name[".text"]
        self.fdes = {
            r["start"]: r["end"]
            for r in eh_frame_records(data, self.sections)[1]
            if text["address"] <= r["start"] < text["address"] + text["size"]
        }

    def read(self, va: int, size: int) -> bytes:
        for s in self.sections:
            if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]:
                at = s["offset"] + va - s["address"]
                return self.data[at : at + size]
        raise ValueError(f"Unmapped {va:#x}")


def object_functions(path: Path) -> dict:
    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        return {}
    shoff = struct.unpack_from("<Q", data, 40)[0]
    entsize, count, shstrndx = struct.unpack_from("<HHH", data, 58)
    heads = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize) for i in range(count)]

    def sec_bytes(i: int) -> bytes:
        return data[heads[i][4] : heads[i][4] + heads[i][5]]

    sym_i = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if sym_i is None:
        return {}
    strings = sec_bytes(heads[sym_i][6])
    shstr = sec_bytes(shstrndx)

    def cstr(buf: bytes, off: int) -> str:
        return buf[off : buf.index(b"\0", off)].decode()

    syms = [struct.unpack_from("<IBBHQQ", sec_bytes(sym_i), at) for at in range(0, heads[sym_i][5], 24)]
    rels_by_sec = {}
    for i, h in enumerate(heads):
        if h[1] == 4:
            raw = sec_bytes(i)
            entries = []
            for at in range(0, len(raw), 24):
                off, info, addend = struct.unpack_from("<QQq", raw, at)
                rtype = info & 0xFFFFFFFF
                sym = syms[info >> 32]
                sname = cstr(strings, sym[0]) if (sym[1] & 15) != 3 else cstr(shstr, heads[sym[3]][0])
                entries.append({"offset": off, "width": 4, "type": rtype, "symbol": sname, "addend": addend})
            rels_by_sec[h[7]] = entries

    found = {}
    for sym in syms:
        if (sym[1] & 15) != 2 or sym[5] == 0:
            continue
        name = cstr(strings, sym[0])
        for wid, _, _, _, pat in BODIES:
            if re.search(pat, name):
                shndx = sym[3]
                body = sec_bytes(shndx)[sym[4] : sym[4] + sym[5]]
                rels = [
                    {
                        "offset": r["offset"] - sym[4],
                        "width": 4,
                        "type": r["type"],
                        "symbol": r["symbol"],
                        "addend": r["addend"],
                    }
                    for r in rels_by_sec.get(shndx, [])
                    if sym[4] <= r["offset"] < sym[4] + sym[5]
                ]
                rels.sort(key=lambda r: r["offset"])
                require(found.setdefault(wid, (body, rels)) == (body, rels), f"Conflicting body for {wid}")
    return found


def normalize_symbols(bodies: list) -> list:
    groups = {}
    for _, rels in bodies:
        for r in rels:
            short = re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", r["symbol"])
            short = re.sub(r"\.llvm\.\d+$", "", re.sub(r"17h[0-9a-f]{16}E", "E", short))
            seen = groups.setdefault(short, [])
            if r["symbol"] not in seen:
                seen.append(r["symbol"])
            idx = seen.index(r["symbol"]) + 1
            r["symbol"] = f"{short}#{idx}"
    return bodies


def rebuild() -> list:
    with tempfile.TemporaryDirectory(prefix="agy-evm-b1-") as tmp:
        tmp_path = Path(tmp)
        empty_home = tmp_path / "cargo_home"
        empty_home.mkdir()
        target_dir = tmp_path / "target"
        env = dict(
            os.environ,
            RUSTFLAGS="-C save-temps -A warnings",
            CARGO_TARGET_DIR=str(target_dir),
            CARGO_HOME=str(empty_home),
        )
        subprocess.run(
            [
                "cargo",
                "+1.95.0",
                "build",
                "--release",
                "--offline",
                "--locked",
                "--quiet",
                "--manifest-path",
                str(PACKET / "harness/Cargo.toml"),
            ],
            check=True,
            env=env,
        )
        found = {}
        for path in sorted((target_dir / "release/deps").glob("agy_evm_b1-*.o")):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f"Conflicting candidate for {key}")
        require(set(found) == {row[0] for row in BODIES}, f"Missing candidates: {set(r[0] for r in BODIES) - set(found)}")
        return normalize_symbols([found[row[0]] for row in BODIES])


def load_recorded(recorded: dict) -> list:
    blob = (PACKET / "body.bin").read_bytes()
    bodies = []
    for rec in recorded["records"]:
        off, length = rec["source_offset"], rec["length"]
        body = blob[off : off + length]
        wid = rec["id"]
        require(digest(body) == rec["source_body_sha256"], f"body.bin digest mismatch for {wid}")
        bodies.append((body, rec["relocations"]))
    return bodies


def check_operands(image: Image, bodies: list) -> dict:
    bound = {}
    for row, (_, rels) in zip(BODIES, bodies):
        start = row[2]
        for r in rels:
            field = start + r["offset"]
            disp = struct.unpack("<i", image.read(field, 4))[0]
            dest = field + disp - r["addend"]
            sym = r["symbol"]
            require(bound.setdefault(sym, dest) == dest, f"Symbol {sym} binds to two target addresses")
    return {k: hex(v) for k, v in sorted(bound.items())}


def check_location(image: Image, va: int = INSPECTOR_LOCATION_VA, expected=INSPECTOR_LOCATION_EXPECTED) -> str:
    ptr = image.relative.get(va)
    require(ptr is not None, f"Missing .rela.dyn entry for Location {va:#x}")
    length, line, col = struct.unpack("<QII", image.read(va + 8, 16))
    text = image.read(ptr, length).decode("utf-8")
    require((text, line, col) == expected, f"Location mismatch: {(text, line, col)} != {expected}")
    return f"{text}:{line}:{col}"


def build_records(image: Image, bodies: list) -> dict:
    records = []
    offset = 0
    for (wid, label, start, end, _), (body, rels) in zip(BODIES, bodies):
        require(image.fdes.get(start) == end, f"FDE extent mismatch for {wid}: {image.fdes.get(start)} != {end}")
        target = image.read(start, end - start)
        cmp = compare(target, body, rels)
        require(cmp["relocation_qualified"], f"Non-relocation mismatch in {wid}: {cmp}")
        require(cmp["non_relocation_difference_offsets"] == [], f"Unexpected diffs in {wid}")
        records.append(
            {
                "id": wid,
                "label": label,
                "start": start,
                "end": end,
                "source_offset": offset,
                "length": len(body),
                "target_body_sha256": digest(target),
                "source_body_sha256": digest(body),
                "raw_equal_bytes": cmp["raw_equal_bytes"],
                "relocation_bytes": cmp["relocation_bytes"],
                "non_relocation_bytes": cmp["non_relocation_bytes"],
                "relocation_qualified": cmp["relocation_qualified"],
                "relocations": rels,
            }
        )
        offset += len(body)
    operands = check_operands(image, bodies)
    loc = check_location(image)
    return {
        "schema_version": 1,
        "component": "evm",
        "target_sha256": TARGET_SHA,
        "body_bin_sha256": digest(b"".join(b for b, _ in bodies)),
        "inspector_location": {"va": hex(INSPECTOR_LOCATION_VA), "value": loc},
        "operand_bindings": operands,
        "controls": list(CONTROLS),
        "records": records,
    }


def run_controls(image: Image, bodies: list) -> None:
    def must_fail(name: str, fn) -> None:
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(f"Negative control did not fail: {name}")

    # 1. Flipped non-relocation byte rejected
    body0, rels0 = bodies[0]
    tgt0 = image.read(BODIES[0][2], BODIES[0][3] - BODIES[0][2])
    flipped = bytearray(body0)
    flipped[0] ^= 0x01
    must_fail("flipped_byte_rejected", lambda: require(compare(tgt0, bytes(flipped), rels0)["relocation_qualified"], "ok"))

    # 2. Truncated body rejected
    must_fail("truncated_body_rejected", lambda: compare(tgt0, body0[:-1], rels0))

    # 3. Shifted target window rejected
    shifted = image.read(BODIES[0][2] + 1, BODIES[0][3] - BODIES[0][2])
    must_fail("shifted_target_rejected", lambda: require(compare(shifted, body0, rels0)["relocation_qualified"], "ok"))

    # 4. Missing relocation rejected
    must_fail("missing_relocation_rejected", lambda: require(compare(tgt0, body0, rels0[:-1])["relocation_qualified"], "ok"))

    # 5. Split operand binding rejected
    bad_bodies = [(b, [dict(r) for r in rs]) for b, rs in bodies]
    bad_bodies[0][1][1]["symbol"] = bad_bodies[0][1][0]["symbol"]
    must_fail("split_operand_binding_rejected", lambda: check_operands(image, bad_bodies))

    # 6. Wrong location rejected
    must_fail("wrong_location_rejected", lambda: check_location(image, INSPECTOR_LOCATION_VA, ("wrong.rs", 1, 1)))

    # 7. Wrong target digest rejected
    must_fail("wrong_target_digest_rejected", lambda: Image(b"not-hl-node"))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()

    image = Image(TARGET.read_bytes())
    if args.write or args.rebuild:
        bodies = rebuild()
    else:
        recorded = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
        bodies = load_recorded(recorded)

    built = build_records(image, bodies)
    run_controls(image, bodies)

    if args.write:
        (PACKET / "body.bin").write_bytes(b"".join(b for b, _ in bodies))
        (PACKET / "records.json").write_text(json.dumps(built, indent=2) + "\n")
    else:
        recorded = json.loads((PACKET / "records.json").read_text())
        require(built == recorded, "Rebuilt/verified records differ from committed records.json")

    for rec in built["records"]:
        s_hex, e_hex = hex(rec["start"]), hex(rec["end"])
        ln, raw_eq, nrel = rec["length"], rec["raw_equal_bytes"], len(rec["relocations"])
        print(f"PASS {s_hex}..{e_hex}: {ln} bytes, {raw_eq} raw-equal, {nrel} relocations, 0 other differences")
    n_ops = len(built["operand_bindings"])
    print(f"PASS {n_ops} operand bindings, {len(CONTROLS)} controls")


if __name__ == "__main__":
    main()
