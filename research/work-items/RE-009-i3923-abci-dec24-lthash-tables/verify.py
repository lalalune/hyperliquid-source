#!/usr/bin/env python3
"""Check the LtHash table constructors and row expansion of node #115 against compiled Rust.

  verify.py              compare the stored compiler bodies with the authenticated ELF
  verify.py --rebuild    also build the model twice, offline, with an empty CARGO_HOME
  verify.py --self-test  also require every corruption control to be rejected
  verify.py --write      rebuild and rewrite bodies.bin, records.json, the shard and the manifest
Nothing compiled here, and no captured binary, is ever executed.
"""
import argparse
import bisect
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

NODE = ROOT / "artifacts/node/115/hl-node"
NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/byte-windows/fp-abci-3923-dec24-lthash-tables.json"
REL = HERE.relative_to(ROOT).as_posix()
TRIPLE = "x86_64-unknown-linux-gnu"

# start, end, symbol role, label
BODIES = [
    (0x36C6100, 0x36C628E, "expand", "LtHash row expansion: BLAKE3 XOF to 2048 bytes, consumes the encoded row"),
    (0x3C27F30, 0x3C28210, "Accounts", "LtHash accounts table: cached hash or rebuild from the prefix scan"),
    (0x3C28210, 0x3C284F0, "Storage", "LtHash storage table: cached hash or rebuild from the prefix scan"),
    (0x3C284F0, 0x3C287D0, "Contracts", "LtHash contracts table: cached hash or rebuild from the prefix scan"),
]
# Functions named by our object's symbol and the start each must have in #115. The registered window at
# that start must carry the given label text, so a binding is not taken from the operand alone.
FUNCTIONS = [
    (r"blake36Hasher12final_output", 0x160AB60, "blake36Hasher12final_output"),
    (r"blake36Hasher6update", 0x160B3A0, "blake36Hasher6update"),
    (r"blake36Hasher8finalize", 0x160BCD0, "blake36Hasher8finalize"),
    (r"blake38platform8Platform6detect", 0x160BEE0, "blake38platform8Platform6detect"),
    (r"blake312OutputReader4fill", 0x1609F60, "blake312OutputReader4fill"),
    (r"Timespec3now", 0x5C842E0, "Timespec3now"),
    (r"Timespec12sub_timespec", 0x5C84210, "Timespec12sub_timespec"),
    (r"futexNtB5_4Once4call", 0x5C87D50, "futexNtB5_4Once4call"),
    (r"panic_in_cleanup", 0x1680CAB, "panic_in_cleanup"),
    (r"^_rjem_sdallocx$", 0x635DE30, "_rjem_sdallocx"),
]
PER_TABLE = {
    "Accounts": {"scan": (0x3D4ACF0, "Account checkpoint prefix scan"), "drop": (0x3CF05F0, "Account route unwind")},
    "Storage": {"scan": (0x3D4A640, "Slot checkpoint prefix scan"), "drop": (0x3CF2520, "Storage route unwind")},
    "Contracts": {"scan": (0x3D4B410, "Contract checkpoint prefix scan"), "drop": (0x3CF0290, "Contract route unwind")},
}
IMPORTS = {"memcpy", "memset"}  # GOT slots filled by GLOB_DAT
UNWIND_PLT = 0x63F0A50
MODE_CELL = 0x64F01C0  # LazyLock storage; its Once word is at +0x18
ONCE_VTABLE, ONCE_METHOD = 0x63FE250, 0x1568980
ONCE_LOCATION = 0x63FE278
IV = struct.pack("<8I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        need(sha(self.data) == NODE_SHA, "node digest")
        with NODE.open("rb") as handle:
            elf = ELFFile(handle)
            self.sections = [(s["sh_addr"], s["sh_offset"], s["sh_size"], s.name) for s in elf.iter_sections()
                             if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS"]
            symbols = elf.get_section_by_name(".dynsym")
            self.dynamic, self.imports = {}, {}
            for name in (".rela.dyn", ".rela.plt"):
                for row in elf.get_section_by_name(name).iter_relocations():
                    if row["r_info_type"] == 8:
                        self.dynamic[row["r_offset"]] = row["r_addend"]
                    elif row["r_info_sym"]:
                        self.imports[row["r_offset"]] = symbols.get_symbol(row["r_info_sym"]).name
            self.header = elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
        head = self.read(self.header, 12)
        need(head[:4] == b"\x01\x1b\x03\x3b", "eh_frame_hdr encoding")
        count = struct.unpack("<I", head[8:12])[0]
        rows = struct.unpack("<%di" % (2 * count), self.read(self.header + 12, 8 * count))
        self.starts = [self.header + v for v in rows[::2]]
        self.fdes = [self.header + v for v in rows[1::2]]

    def read(self, va, size):
        for address, offset, length, _ in self.sections:
            if address <= va and va + size <= address + length:
                return self.data[offset + va - address:offset + va - address + size]
        raise ValueError("unmapped %#x" % va)

    def fde(self, va):
        """Return (end, LSDA address) of the FDE that starts exactly at va."""
        i = bisect.bisect_left(self.starts, va)
        need(i < len(self.starts) and self.starts[i] == va, "not an FDE start: %#x" % va)
        at = self.fdes[i]
        start = at + 8 + struct.unpack("<i", self.read(at + 8, 4))[0]
        need(start == va, "FDE start")
        size = struct.unpack("<I", self.read(at + 12, 4))[0]
        aug = self.read(at + 16, 1)[0]
        lsda = at + 17 + struct.unpack("<i", self.read(at + 17, 4))[0] if aug == 4 else None
        return va + size, lsda


def build(out):
    """Compile vendored sources and the model with rustc only: no Cargo, no registry."""
    home = out / "cargo-home"
    home.mkdir(parents=True)
    env = {**os.environ, "CARGO_HOME": str(home)}
    env.setdefault("RUSTUP_HOME", subprocess.run(["rustup", "show", "home"], capture_output=True, text=True,
                                                check=True).stdout.strip())
    env.pop("RUSTFLAGS", None)
    vendor = HERE / "vendor"
    flags = ["rustc", "+1.95.0", "--target", TRIPLE, "-Copt-level=3", "-Coverflow-checks=on", "-L", ".",
             "--out-dir", ".", "--remap-path-prefix", "%s=/packet" % HERE, "--remap-path-prefix", "%s=/repo" % ROOT]
    crates = [
        ("arrayref", ROOT / "research/work-items/RE-009-i3910-b-writer-native/vendor/arrayref-0.3.9", "2015", []),
        ("arrayvec", vendor / "arrayvec-0.7.8", "2018", []),
        ("cfg_if", ROOT / "src/net-utils/vendor/cfg-if-1.0.5", "2018", []),
        ("constant_time_eq", vendor / "constant_time_eq-0.3.1", "2021", []),
        ("blake3", vendor / "blake3-1.7.0", "2021",
         # What build.rs selects on x86-64. The C and assembly files are not linked, so they are not needed.
         [x for c in ("blake3_sse2_ffi", "blake3_sse41_ffi", "blake3_avx2_ffi", "blake3_avx512_ffi",
                      'feature="std"', 'feature="default"') for x in ("--cfg", c)]
         + [x for c in ("arrayref", "arrayvec", "cfg_if", "constant_time_eq") for x in ("--extern", "%s=lib%s.rlib" % (c, c))]),
    ]
    for name, path, edition, extra in crates:
        subprocess.run(flags + ["--crate-type=rlib", "--cap-lints=allow", "--edition=" + edition,
                                "--crate-name", name, *extra, str(path / "src/lib.rs")], cwd=out, env=env, check=True)
    subprocess.run(flags + ["--crate-type=rlib", "--edition=2021", "--extern", "blake3=libblake3.rlib",
                            "--crate-name", "lthash", str(HERE / "lthash.rs")], cwd=out, env=env, check=True)
    subprocess.run(flags + ["--crate-type=staticlib", "--edition=2021", "-Clto=thin", "-Ccodegen-units=1",
                            "-Csave-temps", "--extern", "blake3=libblake3.rlib", "--extern", "lthash=liblthash.rlib",
                            "--crate-name", "tables", str(HERE / "tables.rs")],
                   cwd=out, env=env, check=True)
    need(not any(home.iterdir()), "CARGO_HOME was used")
    return extract(sorted(out.glob("tables.tables.*.rcgu.o")), sorted(out.glob("tables.blake3.*.rcgu.o")))


def role(name, relocations):
    if "expand17h" in name:
        return "expand"
    if "tables4load17h" in name:
        found = {t for t in PER_TABLE for r in relocations if ("ext_scan_" + t.lower()) in r.get("via", "")}
        need(len(found) == 1, "table identity")
        return found.pop()
    return None


def promoted(name, siblings):
    """Bytes of a constant that ThinLTO moved to another object, followed by its full name."""
    found = set()
    for path in siblings:
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            for s in elf.get_section_by_name(".symtab").get_symbol_by_name(name) or ():
                if isinstance(s["st_shndx"], int):
                    found.add(elf.get_section(s["st_shndx"]).data()[s["st_value"]:])
    need(len(found) == 1 and all(found), "promoted constant")
    return found.pop()


def extract(objects, siblings):
    """Whole FUNC bodies, relocations and exception tables, straight from the compiler objects."""
    result = {}
    for path in objects:
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            symbols = elf.get_section_by_name(".symtab")
            rela = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
            by_place = {}
            for s in symbols.iter_symbols():
                if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int):
                    by_place[s["st_shndx"], s["st_value"]] = s

            def rows(function):
                index, base, size = function["st_shndx"], function["st_value"], function["st_size"]
                out = []
                for r in rela[index].iter_relocations() if index in rela else ():
                    at = r["r_offset"] - base
                    if not 0 <= at < size:
                        continue
                    s = symbols.get_symbol(r["r_info_sym"])
                    row = {"offset": at, "width": 4, "kind": r["r_info_type"], "addend": r["r_addend"]}
                    section = elf.get_section(s["st_shndx"]) if isinstance(s["st_shndx"], int) else None
                    if s["st_info"]["type"] == "STT_SECTION":
                        local = by_place.get((s["st_shndx"], r["r_addend"] + 4))
                        row["symbol"] = local.name if local is not None else section.name
                    else:
                        row["symbol"] = s.name
                    row["symbol"] = re.sub(r"\.llvm\.\d+$", "", row["symbol"])
                    row["_target"] = by_place.get((s["st_shndx"], s["st_value"] + (
                        r["r_addend"] + 4 if s["st_info"]["type"] == "STT_SECTION" else 0)))
                    if section is None and s.name.startswith("anon."):
                        begin = r["r_addend"] + 4
                        row["content"] = promoted(s.name, siblings)[begin:begin + 16].hex()
                    elif section is not None and section.name.startswith(".data.rel.ro"):
                        row["object_size"] = section["sh_size"]
                    out.append(row)
                return out

            for s in symbols.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not isinstance(s["st_shndx"], int):
                    continue
                if "tables4load17h" not in s.name and "tables6expand17h" not in s.name:
                    continue
                relocations = rows(s)
                for row in relocations:
                    # A local scan or drop shim is identified by the external body it reaches.
                    inner = row.pop("_target")
                    if inner is not None:
                        reached = sorted({q["symbol"] for q in rows(inner) if "ext_" in q["symbol"]})
                        if len(reached) == 1:
                            row["via"] = reached[0]
                key = role(s.name, relocations)
                need(key and key not in result, "duplicate body")
                code = elf.get_section(s["st_shndx"]).data()[s["st_value"]:s["st_value"] + s["st_size"]]
                table = elf.get_section_by_name(".gcc_except_table." + s.name)
                need(table is not None, "exception table")
                result[key] = {"code": code, "relocations": relocations, "lsda": table.data()}
    need(set(result) == {b[2] for b in BODIES}, "missing body")
    return result


def destination(node, table, va, row, operand):
    """Check one operand of #115 against what our object asks for at the same offset."""
    symbol, kind = row["symbol"], row["kind"]
    value = va + row["offset"] + 4 + operand
    place = value - (row["addend"] + 4)  # S for a symbol with addend A = place adjustment - 4
    if kind == 9:
        need(row["addend"] == -4, "GOT addend")
        if symbol in IMPORTS:
            need(node.imports.get(value) == symbol, "import slot")
            return {"slot": value, "import": symbol}
        need(value in node.dynamic, "GOT slot")
        reached, out = node.dynamic[value], {"slot": value}
    else:
        reached, out = value, {}
    if row.get("via"):
        what = "scan" if "ext_scan_" in row["via"] else "drop"
        want, label = PER_TABLE[table][what]
        need(table.lower() in row["via"] and kind == 4 and reached == want, "table destination")
        node.fde(reached)
        return {**out, "function": reached, "label": label}
    for pattern, want, label in FUNCTIONS:
        if re.search(pattern, symbol):
            need(reached == want, "function destination")
            node.fde(reached)
            return {**out, "function": reached, "label": label}
    if symbol == "_Unwind_Resume":
        need(kind == 4 and reached == UNWIND_PLT, "unwind stub")
        stub = node.read(reached, 6)
        need(stub[:2] == b"\xff\x25", "PLT stub")
        slot = reached + 6 + struct.unpack("<i", stub[2:])[0]
        need(node.imports.get(slot) == symbol, "unwind import")
        return {"plt": reached, "slot": slot, "import": symbol}
    need(kind == 2, "data field kind")
    if "content" in row:
        need(row["content"] in (IV[:16].hex(), IV[16:].hex()), "constant")
        need(node.read(value, 16).hex() == row["content"], "BLAKE3 IV")
        return {"constant": value, "content": row["content"]}
    if "MODE" in symbol:
        need(place == MODE_CELL, "shared LazyLock")
        return {"lazy_lock": place, "at": value}
    if "object_size" in row:
        # The closure vtable has drop, size, align, call_once and call_mut; a Location has 24 bytes.
        need(value == {0x28: ONCE_VTABLE, 0x18: ONCE_LOCATION}.get(row["object_size"]), "Once vtable or Location")
        need(row["object_size"] != 0x28 or struct.unpack("<QQ", node.read(value + 8, 16)) == (8, 8), "Once closure layout")
        need(node.dynamic.get(ONCE_VTABLE + 0x18) and node.dynamic[ONCE_VTABLE + 0x18] == ONCE_METHOD, "Once method")
        if value == ONCE_LOCATION:
            length, line, column = struct.unpack("<QII", node.read(value + 8, 16))
            path = node.read(node.dynamic[value], length)
            need(path.endswith(b"library/std/src/sync/once.rs") and (line, column) == (219, 20), "Once Location")
        return {"data": value}
    raise ValueError("unknown symbol " + symbol)


def registry_labels():
    return {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"]}


def check_labels(windows):
    for va, label in [f[1:] for f in FUNCTIONS] + [x for t in PER_TABLE.values() for x in t.values()]:
        need(va in windows and label in windows[va]["label"], "registered callee %#x" % va)


def compare(node, spec, body):
    start, end, table, label = spec
    stop, lsda = node.fde(start)
    need(stop == end, "FDE extent")
    target = node.read(start, end - start)
    need(len(body["code"]) == len(target), "object extent")
    relocations = [{k: r[k] for k in ("offset", "width", "kind", "addend")} for r in body["relocations"]]
    result = byte_progress.compare(body["code"], target, relocations)
    need(result["relocation_qualified"], "bytes differ outside relocations")
    links = []
    for row in body["relocations"]:
        need(body["code"][row["offset"]:row["offset"] + 4] == bytes(4), "nonzero RELA field")
        operand = struct.unpack("<i", target[row["offset"]:row["offset"] + 4])[0]
        links.append({"offset": row["offset"], "symbol": row["symbol"], **destination(node, table, start, row, operand)})
    need(node.read(lsda, len(body["lsda"])) == body["lsda"], "exception table")
    return target, relocations, result, links


def assemble(node, bodies):
    raw, records, windows = b"", [], []
    for i, spec in enumerate(BODIES):
        start, end, table, label = spec
        body = bodies[table]
        target, relocations, result, links = compare(node, spec, body)
        offset, raw = len(raw), raw + body["code"]
        records.append({"start": start, "end": end, "role": table, "label": label, "target_body_sha256": sha(target),
                        "source_offset": offset, "source_length": len(target), "source_body_sha256": sha(body["code"]),
                        "relocations": relocations, "links": links, "lsda": body["lsda"].hex(),
                        "object_relocations": body["relocations"],
                        "comparison": {k: result[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes",
                                                              "non_relocation_bytes", "equal_non_relocation_bytes")}})
        windows.append({
            "id": "node115-abci-3923-dec24-lthash-%x" % start, "target": "node115", "component": "abci", "label": label,
            "source_kind": "first-party clean-room rebuild", "start": start, "end": end,
            "target_body_sha256": sha(target), "evidence": REL + "/records.json",
            "boundary_basis": "Complete ELF FDE and STT_FUNC, resolved callees, exception table",
            "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": offset, "length": len(target),
                       "body_sha256": sha(body["code"])},
            "relocations": {"path": REL + "/records.json", "pointer": ["records", i, "relocations"]}})
    need(len({r["source_body_sha256"] for r in records}) == 2, "constructors share their unplaced bytes")
    doc = {"target_sha256": NODE_SHA, "compiler": "rustc 1.95.0 (59807616e)", "records": records}
    return raw, doc, {"schema_version": 1, "windows": windows}


def stored():
    raw = (HERE / "bodies.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_213_2104)
    return {r["role"]: {"code": raw[r["source_offset"]:r["source_offset"] + r["source_length"]],
                        "relocations": r["object_relocations"], "lsda": bytes.fromhex(r["lsda"])}
            for r in doc["records"]}


def controls(node, bodies):
    """Each damaged input must be rejected for the stated reason."""
    import copy
    spec = BODIES[1]
    masked = {i for r in bodies["Accounts"]["relocations"] for i in range(r["offset"], r["offset"] + 4)}
    free = next(i for i in range(300, 736) if i not in masked)

    def rejects(name, reason, change, at=spec):
        damaged = copy.deepcopy(bodies)
        at = change(damaged) or at
        try:
            compare(node, at, damaged[at[2]])
        except ValueError as error:
            need(reason in str(error), "%s: wrong reason: %s" % (name, error))
            print("rejected:", name)
            return
        raise ValueError("control accepted: " + name)

    def flip(key, field, i, bit=1):
        def change(d):
            b = bytearray(d[key][field])
            b[i] ^= bit
            d[key][field] = bytes(b)
        return change

    def swap(d):
        d["Accounts"], d["Storage"] = d["Storage"], d["Accounts"]

    def retarget(old, new):
        def change(d):
            for r in d["Accounts"]["relocations"]:
                if old in r["symbol"]:
                    r["symbol"] = new
        return change

    rejects("one code bit", "bytes differ", flip("Accounts", "code", free))
    rejects("one opcode bit in expand", "bytes differ", flip("expand", "code", 0, 4), BODIES[0])
    rejects("one relocated bit", "nonzero RELA", flip("Accounts", "code", bodies["Accounts"]["relocations"][0]["offset"]))
    rejects("one exception table bit", "exception table", flip("Accounts", "lsda", 6))
    rejects("storage body at accounts", "table destination", swap)
    rejects("wrong function symbol", "function destination", retarget("6Hasher6update", "_ZN6blake36Hasher8finalizeE"))
    rejects("wrong import", "import slot", retarget("memset", "memcpy"))
    rejects("vtable taken for a Location", "Once vtable", lambda d: [r.update(object_size=0x18)
            for r in d["Accounts"]["relocations"] if r.get("object_size") == 0x28] and None)
    rejects("short body", "object extent", lambda d: d["Accounts"].update(code=d["Accounts"]["code"][:-1]))
    rejects("shifted start", "not an FDE start", lambda d: (spec[0] + 1, *spec[1:]))
    rejects("shifted end", "FDE extent", lambda d: (spec[0], spec[1] - 16, *spec[2:]))


def main():
    parser = argparse.ArgumentParser()
    for flag in ("--rebuild", "--self-test", "--write"):
        parser.add_argument(flag, action="store_true")
    args = parser.parse_args()
    node = Node()
    check_labels(registry_labels())
    if args.write or args.rebuild:
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two:
            first, second = build(Path(one) / "a"), build(Path(two) / "other-directory")
        need(first == second, "rebuild differs")
        print("two offline builds with empty CARGO_HOME are identical")
    if args.write:
        raw, doc, shard = assemble(node, first)
        (HERE / "bodies.bin").write_bytes(raw)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        SHARD.write_text(json.dumps(shard, indent=1) + "\n")
    bodies = stored()
    if args.rebuild:
        need(first == bodies, "stored bodies differ from the rebuild")
    raw, doc, shard = assemble(node, bodies)
    need(raw == (HERE / "bodies.bin").read_bytes() and doc == json.loads((HERE / "records.json").read_text()), "records")
    need(shard == json.loads(SHARD.read_text()), "shard")
    for r in doc["records"]:
        c = r["comparison"]
        print("%#x..%#x %-9s %d/%d raw, %d/%d outside %d relocations, exception table %d B equal" % (
            r["start"], r["end"], r["role"], c["raw_equal_bytes"], c["bytes"], c["equal_non_relocation_bytes"],
            c["non_relocation_bytes"], len(r["relocations"]), len(r["lsda"]) // 2))
    if args.self_test:
        controls(node, bodies)
    print("ok")


if __name__ == "__main__":
    main()
