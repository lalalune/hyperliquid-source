#!/usr/bin/env python3
"""Rebuild the packet's independently authored Rust and byte-compare it with node #115.

Reads packet.json (crate directory and compared functions), builds the crate
offline with cargo and rustc 1.95.0 (v0 symbol mangling, ThinLTO, `-C save-temps`)
against its path-patched public dependencies, takes each named function and its
relocations from the post-ThinLTO object and compares it with the complete FDE
extent of node #115 at the recorded address using tools/byte_progress.compare.

Relocation fields are masked in the byte comparison and then checked on their own:
a field that refers to read-only data must select, in the target, the same bytes the
compiled object refers to (strings, string slices, format templates) and a
panic Location must name the same file, line and column. A field that refers to a
function records the function the target selects there; its identity is not proved
by this packet unless the window table says so.

  verify.py            offline check of the committed bodies.bin/records.json
  verify.py --rebuild  also recompile and require byte-identical bodies
  verify.py --write    recompile and rewrite bodies.bin and records.json

Nothing here runs the captured node. Target bytes are read only to compare.
"""
from __future__ import annotations

import argparse
import os
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUSTC = ["rustc", "+1.95.0"]
RUSTC_VERSION = "rustc 1.95.0 (59807616e 2026-04-14)"
CARGO = ["cargo", "+1.95.0", "build", "-q", "--release", "--locked", "--offline", "--bin", "recon"]
MAIN_FLAGS = ["-C", "save-temps", "-C", "symbol-mangling-version=v0", "-A", "warnings"]
PROFILE = dict(opt_level=3, overflow_checks=True, lto="thin", codegen_units=16)
LOCKED = dict(json.loads((PACKET / "packet.json").read_text())["locked"])
EXPECTED_TARGETS = {}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sections(blob: bytes):
    shoff, = struct.unpack_from("<Q", blob, 0x28)
    entsize, count, strndx = struct.unpack_from("<HHH", blob, 0x3A)
    rows = []
    for i in range(count):
        name, kind, flags, addr, off, size, link, info, _align, _ent = struct.unpack_from(
            "<IIQQQQIIQQ", blob, shoff + i * entsize)
        rows.append({"name_off": name, "type": kind, "flags": flags, "addr": addr,
                     "offset": off, "size": size, "link": link, "info": info})
    strtab = rows[strndx]
    for row in rows:
        start = strtab["offset"] + row["name_off"]
        row["name"] = blob[start:blob.index(b"\0", start)].decode()
    return rows


class Target:
    def __init__(self):
        self.blob = TARGET.read_bytes()
        if sha(self.blob) != TARGET_SHA256:
            raise SystemExit("target digest differs from node #115")
        self.secs = {s["name"]: s for s in sections(self.blob)}
        self.text = self.secs[".text"]
        self._fdes = None
        self._relative = None

    def read(self, va: int, size: int) -> bytes:
        text = self.text
        if not (text["addr"] <= va and va + size <= text["addr"] + text["size"]):
            raise ValueError("window outside .text")
        start = text["offset"] + va - text["addr"]
        return self.blob[start:start + size]

    def load(self, va: int, size: int) -> bytes:
        for sec in self.secs.values():
            if sec["flags"] & 2 and sec["type"] != 8 and sec["addr"] <= va < sec["addr"] + sec["size"]:
                start = sec["offset"] + va - sec["addr"]
                return self.blob[start:start + size]
        raise ValueError(f"{va:#x} is not file-backed")

    def pointer(self, va: int):
        """The address a RELATIVE relocation stores at `va`."""
        if self._relative is None:
            rela = self.secs[".rela.dyn"]
            self._relative = {off: add for off, info, add in struct.iter_unpack(
                "<QQq", self.blob[rela["offset"]:rela["offset"] + rela["size"]]) if info & 0xFFFFFFFF == 8}
        return self._relative.get(va)

    def fde_extent(self, va: int) -> int:
        """Size of the .eh_frame FDE whose initial location is exactly `va`."""
        if self._fdes is None:
            hdr = self.secs[".eh_frame_hdr"]
            frame = self.secs[".eh_frame"]
            data = self.blob[hdr["offset"]:hdr["offset"] + hdr["size"]]
            version, ptr_enc, count_enc, table_enc = data[:4]
            if (version, count_enc, table_enc) != (1, 0x03, 0x3B):
                raise ValueError("unexpected .eh_frame_hdr encoding")
            count, = struct.unpack_from("<I", data, 8)
            table = {}
            for i in range(count):
                loc, fde = struct.unpack_from("<ii", data, 12 + 8 * i)
                table[hdr["addr"] + loc] = hdr["addr"] + fde
            self._fdes = (table, frame)
        table, frame = self._fdes
        if va not in table:
            raise ValueError(f"no FDE starts at {va:#x}")
        off = frame["offset"] + table[va] - frame["addr"]
        length, cie = struct.unpack_from("<Ii", self.blob, off)
        if length in (0, 0xFFFFFFFF) or cie == 0:
            raise ValueError("unexpected FDE header")
        begin, extent = struct.unpack_from("<iI", self.blob, off + 8)
        if table[va] + 8 + begin != va:
            raise ValueError("FDE initial location differs from the lookup table")
        return extent


def build(crate: Path):
    version = subprocess.check_output([*RUSTC, "--version"], text=True).strip()
    if version != RUSTC_VERSION:
        raise SystemExit("need " + RUSTC_VERSION + ", found " + version)
    lock = (crate / "Cargo.lock").read_text()
    for name, ver in LOCKED.items():
        if ("name = \"" + name + "\"\nversion = \"" + ver + "\"") not in lock:
            raise SystemExit("Cargo.lock does not pin " + name + " " + ver)
    with tempfile.TemporaryDirectory(prefix="node115-risk-codecs-") as temp:
        env = dict(os.environ, CARGO_TARGET_DIR=temp, RUSTFLAGS=" ".join(MAIN_FLAGS))
        subprocess.check_call([*CARGO, "--manifest-path", str(crate / "Cargo.toml")], env=env)
        objs = [p for p in sorted((Path(temp) / "release" / "deps").glob("*.rcgu.o"))
                if p.read_bytes()[:4] == b"\x7fELF"]
        if not objs:
            raise SystemExit("no post-ThinLTO codegen-unit objects")
        funcs = {}
        for obj in objs:
            funcs.update(functions(obj.read_bytes()))
        return funcs


def portable(node):
    """Cut the build directory and crate version from a panic Location path."""
    raw, nested = bytes.fromhex(node[0]), node[1]
    if len(raw) != 24 or len(nested) != 1 or nested[0][0] != 0 or not nested[0][1]:
        return node
    path = bytes.fromhex(nested[0][1][0])[:struct.unpack_from("<Q", raw, 8)[0]].decode("latin-1")
    if not path.endswith(".rs") or "/src/" not in path:
        return node
    cut = path.rindex("/src/")
    path = re.sub(r"-[0-9].*$", "", path[:cut].split("/")[-1]) + path[cut:]
    raw = raw[:8] + struct.pack("<Q", len(path)) + raw[16:]
    return [raw.hex(), [[0, [path.encode("latin-1").hex(), []]]]]


def functions(obj: bytes):
    secs = sections(obj)
    symtab = next(s for s in secs if s["type"] == 2)
    strtab = secs[symtab["link"]]
    syms = []
    for pos in range(symtab["offset"], symtab["offset"] + symtab["size"], 24):
        name, info, _other, shndx, value, size = struct.unpack_from("<IBBHQQ", obj, pos)
        start = strtab["offset"] + name
        syms.append((obj[start:obj.index(b"\0", start)].decode(), info, shndx, value, size))
    relas = {}
    for sec in secs:
        if sec["type"] == 4:
            relas[sec["info"]] = [struct.unpack_from("<QQq", obj, pos)
                                  for pos in range(sec["offset"], sec["offset"] + sec["size"], 24)]
    def data(sym, addend, depth=0):
        # Content the compiled field refers to: [bytes, nested pointers] or None for code.
        _name, _info, shndx, value, size = sym
        if shndx == 0 or shndx >= len(secs) or secs[shndx]["flags"] & 4 or secs[shndx]["type"] == 8:
            return None
        sec = secs[shndx]
        at = value + addend
        if at < 0 or at >= sec["size"]:
            return None
        end = value + size if size else sec["size"]
        raw = obj[sec["offset"] + at:sec["offset"] + end]
        nested = []
        for off, inf, add in relas.get(shndx, []):
            if at <= off < end and inf & 0xFFFFFFFF == 1:
                child = data(syms[inf >> 32], add, depth + 1) if depth < 3 else None
                nested.append([off - at, child])
        return portable([raw.hex(), nested])
    out = {}
    for name, info, shndx, value, size in syms:
        if info & 0xF != 2 or size == 0 or shndx >= len(secs):
            continue
        sec = secs[shndx]
        body = obj[sec["offset"] + value:sec["offset"] + value + size]
        rows = [{"offset": off - value, "width": 4, "kind": inf & 0xFFFFFFFF, "addend": add,
                 "symbol": syms[inf >> 32][0] or secs[syms[inf >> 32][2]]["name"],
                 "data": data(syms[inf >> 32], add + 4) if inf & 0xFFFFFFFF == 2 else None}
                for off, inf, add in relas.get(shndx, []) if value <= off < value + size]
        out[name] = (body, sorted(rows, key=lambda r: r["offset"]))
    return out


# The 17 packet names use one- or two-digit Rust v0 backreferences. Match
# whole crate tags first (a hash may contain B) and leave BigNtlPriv intact.
_TOKEN = re.compile(r"Cs[0-9A-Za-z]+_(?=[0-9])|B([1-9A-Za-z][0-9A-Za-z]?)_")
_BASE62 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def plain_name(name, *, recorded=False):
    """Compare v0 destinations in the same name after collapsing variable-width tokens."""
    name = re.sub(r"\.llvm\.[0-9]+$", "", name)
    if recorded:
        # packet.json elided the hashes but retained the original byte offsets.
        # records.json relocation symbols give their widths (checked by the tests).
        def restore(m):
            width = 10 if name.startswith("9rmp_serde", m.end()) else 11
            return "Cs" + "x" * width + "_"
        name = re.sub(r"Cs_(?=[0-9])", restore, name)

    spans = []
    def token(m):
        result = "Cs_"
        if m[1]:
            # Nonempty B digits encode offset minus one, counted after "_R".
            value = 0
            for digit in m[1]:
                value = 62 * value + _BASE62.index(digit)
            dest = 3 + value
            if dest >= m.start() or any(a < dest < b for a, b in spans):
                return "!invalid!"
            # Count each preceding token as one position, preserving its start.
            pos = dest - sum(b - a - 1 for a, b in spans if b <= dest)
            result = f"@{pos}@"
        spans.append(m.span())
        return result
    return _TOKEN.sub(token, name)


def pick(funcs, item):
    """The compiled function with this plain name; several copies must have one body."""
    expected = plain_name(item["symbol"], recorded=True)
    hits = [v for k, v in funcs.items() if plain_name(k) == expected]
    if not hits or any(h[0] != hits[0][0] for h in hits):
        raise ValueError(f"expected one body for {item['symbol']}, found {len(hits)}")
    return hits[0]


def strip(rows):
    return [{k: v for k, v in row.items() if k in ("offset", "width", "kind", "addend")} for row in rows]


def resolve(rows, captured, start):
    """Address each masked field selects in node #115 (S = field - A + P)."""
    for row in rows:
        field, = struct.unpack_from("<i", captured, row["offset"])
        target = field - row["addend"] + start + row["offset"]
        row["resolved"] = f"{target:#x}"
    return rows


def same_data(target, va, node):
    """Description of what the target holds at `va` if it equals the compiled data, else None."""
    raw, nested = bytes.fromhex(node[0]), node[1]
    if not nested:
        return repr(raw.decode("latin-1")) if target.load(va, len(raw)) == raw else None
    first = nested[0]
    if len(raw) == 24 and len(nested) == 1 and first[0] == 0 and first[1]:
        path = bytes.fromhex(first[1][0])[:struct.unpack_from("<Q", raw, 8)[0]].decode("latin-1")
        if path.endswith(".rs"):  # core::panic::Location: the crate directory prefix differs per build
            length, line, col = struct.unpack("<QII", target.load(va + 8, 16))
            theirs = target.load(target.pointer(va), length).decode("latin-1")
            if (line, col) == struct.unpack_from("<II", raw, 16) and theirs.endswith("/" + path):
                return f"Location {theirs}:{line}:{col}"
            return None
    holes = {o for off, _child in nested for o in range(off, off + 8)}
    theirs = target.load(va, len(raw))
    if any(theirs[i] != raw[i] for i in range(len(raw)) if i not in holes):
        return None
    parts = []
    for off, child in nested:
        pointer = target.pointer(va + off)
        if pointer is None:
            return None
        if child is None:
            parts.append(f"code {pointer:#x}")
            continue
        size = struct.unpack_from("<Q", raw, off + 8)[0] if off + 16 <= len(raw) else None
        if size is not None and size <= len(child[0]) // 2:
            child = [child[0][:2 * size], [c for c in child[1] if c[0] < size]]
        text = same_data(target, pointer, child)
        if text is None:
            return None
        parts.append(text)
    return "[" + ", ".join(parts) + "]"


def check_fields(target, record_id, rows):
    """Compare the data behind every data relocation; name the function behind the others."""
    checked = 0
    for row in rows:
        va = int(row["resolved"], 16)
        node = row["data"]
        if node is not None:
            text = same_data(target, va, node)
            if text is None:
                raise SystemExit(f"{record_id}: data behind {row} differs")
            row["content"] = text
            wrong = [f"{int(node[0][:2], 16) ^ 1:02x}" + node[0][2:], node[1]]
            if not node[1] and same_data(target, va, wrong) is not None:
                raise SystemExit(f"{record_id}: corrupted data still compares equal")
            checked += 1
        elif row["kind"] in (9, 41, 42):
            pointer = target.pointer(va)
            row["function"] = f"{pointer:#x}" if pointer else "import"
    return checked


def load_config():
    return json.loads((PACKET / "packet.json").read_text())


def make_records(config, target, funcs):
    bodies, records = bytearray(), []
    for item in config["windows"]:
        start = int(item["start"], 16)
        body, rows = pick(funcs, item)
        relocations = [dict(row) for row in rows]
        extent = target.fde_extent(start)
        record = {"id": item["id"], "function": item["function"], "component": item.get("component", config["component"]),
                  "role": item["role"], "attribution": item["attribution"],
                  "dependency": item.get("dependency"),
                  "start": start, "end": start + extent, "start_hex": f"{start:#x}",
                  "end_hex": f"{start + extent:#x}", "target_fde_bytes": extent,
                  "built_bytes": len(body), "source_offset": len(bodies),
                  "source_body_sha256": sha(body),
                  "target_body_sha256": sha(target.read(start, extent))}
        if len(body) == extent:
            resolve(relocations, target.read(start, extent), start)
            result = bp.compare(body, target.read(start, extent), strip(relocations))
            check_fields(target, item["id"], relocations)
            record.update(status="relocation-qualified" if result["relocation_qualified"] else "unmatched",
                          relocations=relocations,
                          **{k: result[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes",
                                                    "non_relocation_bytes", "equal_non_relocation_bytes",
                                                    "raw_equal", "relocation_qualified",
                                                    "non_relocation_difference_offsets")})
            if result["raw_equal"]:
                record["status"] = "raw-equal"
        else:
            record.update(status="unmatched-extent", relocations=None)
        bodies += body
        records.append(record)
    return bytes(bodies), records


def summary(records):
    aligned = [r for r in records if r["relocations"] is not None]
    return {"windows": len(records),
            "target_bytes": sum(r["target_fde_bytes"] for r in records),
            "raw_equal_windows": sum(r["status"] == "raw-equal" for r in records),
            "relocation_qualified_windows": sum(r.get("relocation_qualified", False) for r in records),
            "unmatched_windows": sum(not r.get("relocation_qualified", False) for r in records),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in aligned),
            "relocation_bytes": sum(r["relocation_bytes"] for r in aligned),
            "non_relocation_difference_bytes": sum(len(r["non_relocation_difference_offsets"]) for r in aligned)}


def document(config, records):
    return {"work_item": PACKET.name, "task": config["task"], "component": config["component"],
            "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA256},
            "crate": config["crate"], "compiler": RUSTC_VERSION,
            "build": dict(cargo=CARGO, rustc_flags=MAIN_FLAGS, profile=PROFILE, locked=LOCKED),
            "boundary": "complete .eh_frame FDE extent at each start address",
            "summary": summary(records), "records": records}


def check_committed(config, target):
    doc = json.loads((PACKET / "records.json").read_text())
    bodies = (PACKET / "bodies.bin").read_bytes()
    if doc["target"]["sha256"] != TARGET_SHA256 or doc["summary"] != summary(doc["records"]):
        raise SystemExit("records.json header or summary is inconsistent")
    if [r["id"] for r in doc["records"]] != [w["id"] for w in config["windows"]]:
        raise SystemExit("records.json does not list the configured windows")
    intervals, controls, fields = [], 0, 0
    for record in doc["records"]:
        bindings = {}
        start, end = record["start"], record["end"]
        if target.fde_extent(start) != end - start:
            raise SystemExit(f"{record['id']}: window is not the complete FDE")
        captured = target.read(start, end - start)
        body = bodies[record["source_offset"]:record["source_offset"] + record["built_bytes"]]
        if sha(body) != record["source_body_sha256"] or sha(captured) != record["target_body_sha256"]:
            raise SystemExit(f"{record['id']}: body digest changed")
        intervals.append((start, end))
        if record["relocations"] is None:
            if len(body) == len(captured):
                raise SystemExit(f"{record['id']}: extent-mismatch record has equal extents")
            continue
        result = bp.compare(body, captured, strip(record["relocations"]))
        for key in ("raw_equal_bytes", "relocation_bytes", "raw_equal", "relocation_qualified",
                    "non_relocation_difference_offsets"):
            if result[key] != record[key]:
                raise SystemExit(f"{record['id']}: recorded {key} differs from the recomputed value")
        if not result["relocation_qualified"]:
            continue
        fields += check_fields(target, record["id"], [dict(r) for r in record["relocations"]])
        # A masked field is only a relocation if every site of one symbol selects one address.
        expected = resolve([dict(r) for r in record["relocations"]], captured, start)
        for row, again in zip(record["relocations"], expected):
            if row["resolved"] != again["resolved"]:
                raise SystemExit(f"{record['id']}: recorded relocation address differs")
            key = (row["symbol"], row["kind"] in (9, 41, 42))
            if row["data"] is None and bindings.setdefault(key, row["resolved"]) != row["resolved"]:
                raise SystemExit(f"{record['id']}: {row['symbol']} selects two target addresses")
        # Negative controls: each must stop the window from qualifying.
        masked = {o for r in record["relocations"] for o in range(r["offset"], r["offset"] + 4)}
        free = next(i for i in range(len(body)) if i not in masked)
        flipped = bytearray(body)
        flipped[free] ^= 0x01
        if bp.compare(bytes(flipped), captured, strip(record["relocations"]))["relocation_qualified"]:
            raise SystemExit(f"{record['id']}: corrupted body still qualifies")
        shifted = target.read(start + 1, end - start)
        if bp.compare(body, shifted, strip(record["relocations"]))["relocation_qualified"]:
            raise SystemExit(f"{record['id']}: shifted target window still qualifies")
        controls += 2
        if not result["raw_equal"]:
            if bp.compare(body, captured, [])["relocation_qualified"]:
                raise SystemExit(f"{record['id']}: qualifies without its relocation mask")
            controls += 1
    resolved = {r["resolved"] for rec in doc["records"] for r in rec["relocations"] or []}
    for va, what in EXPECTED_TARGETS.items():
        if va not in resolved:
            raise SystemExit("expected masked call target missing: " + va + " " + what)
        controls += 1
    intervals.sort()
    if any(a[1] > b[0] for a, b in zip(intervals, intervals[1:])):
        raise SystemExit("windows overlap")
    return doc, bodies, controls, fields


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--report", action="store_true")
    args = parser.parse_args()
    config, target = load_config(), Target()
    if args.write or args.rebuild:
        bodies, records = make_records(config, target, build(ROOT / config["crate"]))
        if args.write:
            (PACKET / "bodies.bin").write_bytes(bodies)
            (PACKET / "records.json").write_text(json.dumps(document(config, records), indent=1) + "\n")
    doc, committed, controls, fields = check_committed(config, target)
    def plain(rows):
        # Symbol names carry build-path-dependent hashes; they are descriptive only.
        return [{**r, "relocations": r["relocations"] and
                 [{k: v for k, v in x.items() if k != "symbol"} for x in r["relocations"]]} for r in rows]
    if args.rebuild and (committed != bodies or plain(doc["records"]) != plain(records)):
        raise SystemExit("rebuilt bodies differ from the committed packet")
    if args.report:
        for record in doc["records"]:
            body = committed[record["source_offset"]:record["source_offset"] + record["built_bytes"]]
            captured = target.read(record["start"], record["end"] - record["start"])
            print(f"{record['id']} {record['start_hex']}..{record['end_hex']} status={record['status']} "
                  f"built={record['built_bytes']} target={record['target_fde_bytes']}")
            for row in record["relocations"] or []:
                o = row["offset"]
                print(f"  reloc +{o:#06x} kind={row['kind']:<2} addend={row['addend']:<3} "
                      f"built={body[o:o + 4].hex()} target={captured[o:o + 4].hex()} -> {row["resolved"]} {row["symbol"][:150]}".rstrip(),
                      *([f"= {row["content"]}"] if row.get("content") else []),
                      *([f"-> {row["function"]}"] if row.get("function") else []))
            if record["relocations"] is not None:
                print(f"  bytes={record['bytes']} raw_equal={record['raw_equal_bytes']} "
                      f"relocation_field={record['relocation_bytes']} "
                      f"non_relocation_differences={record['non_relocation_difference_offsets']}")
    s = doc["summary"]
    print(f"{PACKET.name}: {s['relocation_qualified_windows']}/{s['windows']} complete FDEs "
          f"relocation-qualified ({s['raw_equal_windows']} raw-equal), {s['target_bytes']} target bytes, "
          f"{s['raw_equal_bytes']} raw-equal bytes, {s['non_relocation_difference_bytes']} "
          f"non-relocation differences, {s['unmatched_windows']} unmatched, "
          f"{fields} data fields equal, {controls} negative controls rejected"
          + (", rebuild identical" if args.rebuild else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
