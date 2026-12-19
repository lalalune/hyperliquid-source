#!/usr/bin/env python3
"""RE-010 #3924: approve-agent entry handler, three #115 router copies, relocation-qualified.

Default: check the committed unplaced compiler bodies (bodies.bin) and records.json against node #115.
--build: rebuild the probe twice offline (rustc 1.95.0) and require the committed bodies and relocations,
then build the negative control and require its recorded differences. --write: store new output.
The node binary is read, never executed. No target byte is written into a rebuilt body.
"""
import argparse
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from action_wire_signing_digest_115 import Image  # noqa: E402
from byte_progress import compare, digest, require  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
SIZE = 1110
# copy, rebuilt symbol, handler FDE start, wrapper FDE start (RE-010-node115-action-entry-inventory/entries.tsv)
COPIES = [
    ("central", "approve_agent_c", 0x2cf0c40, 0x2c05c70),
    ("timed", "approve_agent_a", 0x532f3a0, 0x553a100),
    ("recording", "approve_agent_b", 0x532ef40, 0x5548310),
]
WEEK = struct.pack("<d", 604800.0)
# Fields in body order: (label, kind, rebuilt symbol stem, check)
FIELDS = [
    ("week", 2, ".LCPI", "data"), ("duration_from_seconds", 9, "duration_from_seconds", "got"),
    ("overflowing_add_signed", 9, "overflowing_add_signed", "got"), ("datetime_max", 2, "anon", "data"),
    ("add_days", 9, "add_days", "got"), ("parse_agent_name", 9, "parse_agent_name", "got"),
    ("datetime_max", 2, "anon", "data"), ("week", 2, ".LCPI", "data"),
    ("duration_from_seconds", 9, "duration_from_seconds", "got"),
    ("overflowing_add_signed", 9, "overflowing_add_signed", "got"), ("datetime_max", 2, "anon", "data"),
    ("add_days", 9, "add_days", "got"), ("datetime_max", 2, "anon", "data"),
    ("approve", 4, "7approve17h", "direct"),
]
NEGATIVE = [("        } else if n.is_empty() {\n            r = Ok(None);\n        }\n", "        }\n"),
            ("    let name = r?;\n", "    let name = r?.filter(|n| !n.is_empty());\n")]
NEGATIVE_SPELLING = "empty test after the ? (r?.filter(|n| !n.is_empty()))"


def clean(name):
    """Symbol without the hash suffix, which depends on the checkout path."""
    name = name.split(".llvm.")[0]
    if name.startswith("anon."):
        return "anon"
    at = name.rfind("17h")
    return name[:at + 3] if at >= 0 and len(name) == at + 20 else name


def build(source=None):
    probe = HERE / "probe"
    lib = probe / "agent/src/lib.rs"
    original = lib.read_text()
    try:
        if source is not None:
            lib.write_text(source)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as out:
            subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                            "--manifest-path", str(probe / "Cargo.toml"), "-p", "agent", "--lib",
                            "--target-dir", out, "--", "-Csave-temps"], check=True, cwd=ROOT,
                           stderr=subprocess.DEVNULL,
                           env={**os.environ, "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all"})
            found, defined, objects = {}, {}, []
            for path in sorted(Path(out, "release/deps").glob("agent*.rcgu.o")):
                elf = ELFFile(io.BytesIO(path.read_bytes()))
                objects.append(elf)
                for sym in elf.get_section_by_name(".symtab").iter_symbols():
                    if sym["st_info"]["type"] == "STT_OBJECT" and sym["st_shndx"] not in ("SHN_UNDEF", "SHN_ABS"):
                        sec = elf.get_section(sym["st_shndx"])
                        defined[sym.name] = sec.data()[sym["st_value"]:sym["st_value"] + sym["st_size"]]
            for elf in objects:
                symtab = elf.get_section_by_name(".symtab")
                for sym in symtab.iter_symbols():
                    if not (sym.name.startswith("approve_agent_") and sym["st_info"]["type"] == "STT_FUNC"
                            and sym["st_shndx"] != "SHN_UNDEF"):
                        continue
                    sec = elf.get_section(sym["st_shndx"])
                    require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "function is its own section")
                    rows = []
                    for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                        s = symtab.get_symbol(r["r_info_sym"])
                        name = elf.get_section(s["st_shndx"]).name if s["st_info"]["type"] == "STT_SECTION" else s.name
                        data = None
                        if r["r_info_type"] == 2:
                            if s["st_shndx"] != "SHN_UNDEF":
                                at = s["st_value"] + r["r_addend"] + 4
                                raw = elf.get_section(s["st_shndx"]).data()
                                data = raw[at:at + (len(defined[name]) if name in defined else 8)]
                            else:
                                require(r["r_addend"] == -4, "data addend")
                                data = defined[name]
                            data = data.hex()
                        rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"],
                                         symbol=clean(name), data=data))
                    require(sym.name not in found, "one body per symbol")
                    found[sym.name] = (sec.data(), sorted(rows, key=lambda row: row["offset"]))
            return found
    finally:
        lib.write_text(original)


def bind(image, body, rows, start):
    """Check every relocation field of one copy against the #115 bytes; return the bound rows."""
    native = bytes(image.blob[image.offset(start):image.offset(start) + SIZE])
    require(len(rows) == len(FIELDS), "relocation count")
    relative = image.relative()
    bound = []
    for row, (label, kind, stem, how) in zip(rows, FIELDS):
        off = row["offset"]
        require(row["kind"] == kind and row["addend"] == -4 and stem in row["symbol"], "field %s at %d" % (label, off))
        require(body[off:off + 4] == bytes(4), "unplaced field " + label)
        dest = start + off + 4 + struct.unpack_from("<i", native, off)[0]
        out = dict(row, label=label, destination=hex(dest))
        if how == "data":
            want = bytes.fromhex(row["data"])
            require(label != "week" or want == WEEK, "rebuilt week constant")
            got = bytes(image.blob[image.offset(dest):image.offset(dest) + len(want)])
            require(got == want, "data content " + label)
            out["target_data"] = got.hex()
        elif how == "got":
            require(native[off - 2:off] == body[off - 2:off] == b"\xff\x15", "GOT call " + label)
            require(dest in relative, "RELATIVE GOT slot " + label)
            fn = relative[dest]
            require(image.exact_fde(fn)[0] == fn, "GOT function is an FDE start " + label)
            out["got_function"] = hex(fn)
        else:
            require(native[off - 1] == body[off - 1] == 0xE8, "direct call " + label)
            require(image.exact_fde(dest)[0] == dest, "direct callee is an FDE start")
        bound.append(out)
    return native, bound


def wrapper_call(image, wrapper, handler):
    lo, hi = image.exact_fde(wrapper)
    blob, base = image.blob, image.offset(lo)
    sites = [lo + i for i in range(hi - lo - 4) if blob[base + i] == 0xE8
             and lo + i + 5 + struct.unpack_from("<i", blob, base + i + 1)[0] == handler]
    require(len(sites) >= 1, "wrapper %#x calls handler %#x" % (wrapper, handler))
    return [hex(s) for s in sites]


def records(image, found):
    bodies, recs, seen, offset = b"", [], {}, 0
    for role, symbol, start, wrapper in COPIES:
        require(image.exact_fde(start) == (start, start + SIZE), "complete FDE %#x" % start)
        body, rows = found[symbol]
        require(len(body) == SIZE, "rebuilt size %s" % role)
        native, bound = bind(image, body, rows, start)
        result = compare(body, native, bound)
        require(result["relocation_qualified"], "non-relocation difference in %s" % role)
        for row in bound:
            if row["kind"] != 4:
                seen.setdefault(row["symbol"], row["destination"])
                require(seen[row["symbol"]] == row["destination"], "one destination per shared symbol")
        mutations = 0
        for i in range(SIZE):
            if any(r["offset"] <= i < r["offset"] + 4 for r in bound):
                continue
            for bit in range(8):
                mutated = bytearray(body)
                mutated[i] ^= 1 << bit
                require(not compare(bytes(mutated), native, bound)["relocation_qualified"], "mutation accepted")
                mutations += 1
        recs.append(dict(role=role, start=start, end=start + SIZE, source_offset=offset,
                         source_body_sha256=digest(body), target_body_sha256=digest(native),
                         wrapper=hex(wrapper), wrapper_calls=wrapper_call(image, wrapper, start),
                         relocations=bound, comparison=result, rejected_mutations=mutations))
        bodies += body
        offset += SIZE
    approve = [r["relocations"][-1]["destination"] for r in recs]
    require(len(set(approve)) == 3, "one approve monomorph per copy")
    return bodies, recs


def negative(found, image):
    body, rows = found["approve_agent_c"]
    start = COPIES[0][2]
    native = bytes(image.blob[image.offset(start):image.offset(start) + SIZE])
    masked = {i for r in rows for i in range(r["offset"], r["offset"] + 4)}
    if len(body) != SIZE:
        return dict(spelling=NEGATIVE_SPELLING, bytes=len(body))
    diff = [i for i in range(SIZE) if body[i] != native[i] and i not in masked]
    require(diff, "negative control matches")
    return dict(spelling=NEGATIVE_SPELLING, bytes=len(body), non_relocation_difference_offsets=diff)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    blob = NODE.read_bytes()
    require(digest(blob) == SHA, "wrong #115 digest")
    image = Image(blob)
    doc_path, bin_path = HERE / "records.json", HERE / "bodies.bin"
    if args.build or args.write:
        found = build()
        require(build() == found, "repeat build differs")
        bodies, recs = records(image, found)
        source = (HERE / "probe/agent/src/lib.rs").read_text()
        for old, new in NEGATIVE:
            require(source.count(old) == 1, "negative control anchor")
            source = source.replace(old, new)
        control = negative(build(source), image)
        doc = dict(packet=HERE.name, target=dict(path="artifacts/node/115/hl-node", sha256=SHA),
                   toolchain="rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units",
                   records=recs, negative_control=control)
        if args.write:
            bin_path.write_bytes(bodies)
            doc_path.write_text(json.dumps(doc, indent=1) + "\n")
        require(bin_path.read_bytes() == bodies, "committed bodies differ from the rebuild")
        require(json.loads(doc_path.read_text()) == json.loads(json.dumps(doc)), "committed records differ")
    doc = json.loads(doc_path.read_text())
    bodies = bin_path.read_bytes()
    for rec, (role, _, start, wrapper) in zip(doc["records"], COPIES):
        body = bodies[rec["source_offset"]:rec["source_offset"] + SIZE]
        require(digest(body) == rec["source_body_sha256"] and rec["start"] == start, "record " + role)
        require(image.exact_fde(start) == (start, start + SIZE), "complete FDE %#x" % start)
        native, bound = bind(image, body, [{k: r[k] for k in ("offset", "width", "kind", "addend", "symbol", "data")}
                                           for r in rec["relocations"]], start)
        require(bound == rec["relocations"], "relocation binding " + role)
        result = compare(body, native, bound)
        require(result == rec["comparison"] and result["relocation_qualified"], "comparison " + role)
        require(wrapper_call(image, wrapper, start) == rec["wrapper_calls"], "wrapper call " + role)
        print(role, hex(start), "FDE %d B" % SIZE, "raw-equal %d" % result["raw_equal_bytes"],
              "relocation bytes %d" % result["relocation_bytes"],
              "non-relocation equal %d/%d" % (result["equal_non_relocation_bytes"], result["non_relocation_bytes"]),
              "mutations rejected %d" % rec["rejected_mutations"], "approve", rec["relocations"][-1]["destination"])
    print("negative control", json.dumps(doc["negative_control"]))
    print("OK")


if __name__ == "__main__":
    main()
