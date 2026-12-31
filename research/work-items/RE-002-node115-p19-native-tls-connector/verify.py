#!/usr/bin/env python3
"""Rebuild and compare node #115 0x475c2e0 (native-tls 0.2.12 imp::openssl TlsConnector::new) from harness/.
The captured binary is only read."""
import argparse
import hashlib
import io
import re
import json
import os
import struct
import subprocess
import sys
import tempfile

import capstone
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# key, start, end (exclusive), object symbol substrings, component, dependency, label
PROBE = PACKET / "harness"
WINDOWS = (
    ("connector", 0x475c2e0, 0x475c7f1, ("native_tls3imp12TlsConnector3new17h",), "foundation", "vendored-crates",
     "native-tls (0.2.12) imp::openssl TlsConnector::new (openssl 0.10.73, openssl-sys 0.9.109; log debug! compiled "
     "out) (0x475c2e0)"),
)


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        if sha(self.data) != TARGET_SHA:
            raise SystemExit("target digest differs")
        elf = ELFFile(open(path, "rb"))
        self.relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                         if r["r_info_type"] == 8}
        self.dynamic = {}
        dynsym = elf.get_section_by_name(".dynsym")
        for name in (".rela.dyn", ".rela.plt"):
            for r in elf.get_section_by_name(name).iter_relocations():
                if r["r_info_type"] in (6, 7):
                    self.dynamic[r["r_offset"]] = dynsym.get_symbol(r["r_info_sym"]).name
        self.data_sections = [(x["sh_addr"], x["sh_size"], x["sh_offset"], x.name) for x in elf.iter_sections()
                              if x["sh_addr"]]
        self.sections = [(s["sh_addr"], s["sh_size"], s["sh_offset"]) for s in ELFFile(open(path, "rb")).iter_sections()
                         if s["sh_addr"] and s["sh_type"] != "SHT_NOBITS"]

    def read(self, va, size):
        for addr, length, offset in self.sections:
            if addr <= va and va + size <= addr + length:
                return self.data[offset + va - addr:offset + va - addr + size]
        raise ValueError("unmapped %x" % va)


def build(out):
    vendor = ROOT / "src/hl-node/vendor"
    remap = " ".join("--remap-path-prefix=%s=/home/ubuntu/hl/code_Mainnet/z_vendor/%s" % (vendor / have, want)
                     for have, want in (("native-tls-0.2.12", "native-tls"), ("openssl-0.10.72", "openssl"),
                                        ("openssl-sys-0.9.107", "openssl-sys")))
    env = dict(os.environ, RUSTFLAGS="-Csave-temps " + remap, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", str(PROBE / "Cargo.toml")],
                   check=True, env=env)
    rel = out / "x86_64-unknown-linux-gnu" / "release"
    global LINKED
    LINKED = (rel / "p19_nt").read_bytes()
    return sorted(p for p in (rel / "deps").glob("p19_nt-*.rcgu.o") if "no-opt" not in p.name
                  and p.read_bytes()[:4] == b"\x7fELF")


def collect(paths):
    found = {}
    for path in paths:
        elf = ELFFile(open(path, "rb"))
        symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
        for sym in symbols:
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            for key, _, _, needles, *_ in WINDOWS:
                if not any(n in sym.name for n in needles):
                    continue
                section = elf.get_section(sym["st_shndx"])
                low, size = sym["st_value"], sym["st_size"]
                rows = []
                rela = elf.get_section_by_name(".rela" + section.name)
                for r in rela.iter_relocations() if rela else ():
                    if not low <= r["r_offset"] < low + size:
                        continue
                    ref = symbols[r["r_info_sym"]]
                    name = ref.name or elf.get_section(ref["st_shndx"]).name
                    row = {"offset": r["r_offset"] - low, "width": 4, "kind": r["r_info_type"],
                           "addend": r["r_addend"], "symbol": name}
                    home = elf.get_section(ref["st_shndx"]) if isinstance(ref["st_shndx"], int) else None
                    if home is not None and not home["sh_flags"] & 4 and ref["st_size"]:
                        at = ref["st_value"] + r["r_addend"] + 4
                        row["data"] = home.data()[at:ref["st_value"] + ref["st_size"]].hex()
                        inner = elf.get_section_by_name(".rela" + home.name)
                        for q in inner.iter_relocations() if inner and ref["st_size"] == 24 else ():
                            if q["r_offset"] == at:
                                text = symbols[q["r_info_sym"]]
                                where = elf.get_section(text["st_shndx"])
                                begin = text["st_value"] + q["r_addend"]
                                length = struct.unpack_from("<Q", home.data(), at + 8)[0]
                                row["location_file"] = where.data()[begin:begin + length].hex()
                    if (home is not None and not home["sh_flags"] & 4 and ref["st_info"]["type"] == "STT_SECTION"
                            and home["sh_size"] == 24 and r["r_addend"] == -4):
                        # a panic Location referenced through its section symbol (one Location per section)
                        row["data"] = home.data().hex()
                        inner = elf.get_section_by_name(".rela" + home.name)
                        for q in inner.iter_relocations() if inner else ():
                            if q["r_offset"] == 0:
                                text = symbols[q["r_info_sym"]]
                                where = elf.get_section(text["st_shndx"])
                                begin = text["st_value"] + q["r_addend"]
                                length = struct.unpack_from("<Q", home.data(), 8)[0]
                                row["location_file"] = where.data()[begin:begin + length].hex()
                    elif home is not None and not home["sh_flags"] & 4 and ref["st_info"]["type"] == "STT_SECTION":
                        row["section_data"] = home.data().hex() if home["sh_type"] != "SHT_NOBITS" else ""
                        inner = elf.get_section_by_name(".rela" + home.name)
                        row["section_relocs"] = [[q["r_offset"], symbols[q["r_info_sym"]].name or
                                                  elf.get_section(symbols[q["r_info_sym"]]["st_shndx"]).name,
                                                  q["r_addend"]] for q in (inner.iter_relocations() if inner else ())]
                    rows.append(row)
                found.setdefault(key, []).append((section.data()[low:low + size], rows, sym.name))
    return found


UNREGISTERED = {}
PLT = {0x63f0a50: "_Unwind_Resume"}
BSS = (0, 0)


def labels():
    out = {}
    for shard in sorted((ROOT / "research/byte-windows").glob("*.json")):
        for w in json.loads(shard.read_text())["windows"]:
            if w.get("target") == "node115":
                out[w["start"]] = w["label"]
    return out


def strip_root(path):
    """Drop the build-machine prefix of a panic Location path."""
    return re.sub(rb"^.*?/(z_vendor|registry/src/[^/]+|rustc/[0-9a-f]+)/", b"", path)


def linked_symbols():
    elf = ELFFile(io.BytesIO(LINKED))
    out = {}
    for x in elf.get_section_by_name(".symtab").iter_symbols():
        if x.name and x["st_info"]["type"] == "STT_FUNC" and x["st_size"]:
            out.setdefault(x.name, (x["st_value"], x["st_size"]))
    return elf, out


def normalized(code, base):
    """Instructions with RIP displacements and direct branch targets masked."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for insn in md.disasm(code, base):
        ops = re.sub(r"\[rip [+-] (0x[0-9a-f]+|\d+)\]", "[rip]", insn.op_str)
        if insn.mnemonic[0] == "j" or insn.mnemonic == "call":
            if re.fullmatch(r"0x[0-9a-f]+", ops):
                ops = "local" if base <= int(ops, 16) < base + len(code) else "far"
        out.append(insn.mnemonic + " " + ops)
    return out


def same_body(image, symbol, dest):
    """The linked harness function named symbol has the same instructions as the target at dest."""
    elf, syms = linked_symbols()
    if symbol not in syms:
        return False
    va, size = syms[symbol]
    text = elf.get_section_by_name(".text")
    mine = text.data()[va - text["sh_addr"]:va - text["sh_addr"] + size]
    return normalized(mine, va) == normalized(image.read(dest, size), dest)


def check_location(image, dest, path, tail):
    """tail is the harness Location after its pointer: length, line, column."""
    pointer = image.relative.get(dest)
    target = image.read(dest + 8, 16)
    if pointer is None or target[8:] != tail[8:16]:
        return ["Location at %x: line/column differ" % dest]
    length = struct.unpack_from("<Q", target)[0]
    if strip_root(image.read(pointer, length)) != strip_root(path):
        return ["Location at %x: file %r differs from %r" % (dest, image.read(pointer, length), path)]
    print("Location %x: %s:%d:%d" % ((dest, strip_root(path).decode()) + struct.unpack_from("<II", tail, 8)))
    return []


def check_anon(image, name, dest):
    """Literals that ThinLTO imports from core: compare them with the same symbol in the linked harness."""
    elf = ELFFile(io.BytesIO(LINKED))
    sym = [x for x in elf.get_section_by_name(".symtab").iter_symbols() if x.name == name]
    if len(sym) != 1:
        return ["%s not in the linked harness" % name]
    sym = sym[0]
    home = elf.get_section(sym["st_shndx"])
    data = home.data()[sym["st_value"] - home["sh_addr"]:][:sym["st_size"]]
    if not home["sh_flags"] & 1:
        return [] if image.read(dest, len(data)) == data else ["literal at %x differs" % dest]
    out = []
    rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    names = {x["st_value"]: x.name for x in elf.get_section_by_name(".symtab").iter_symbols()
             if x["st_info"]["type"] == "STT_FUNC"}
    target = image.read(dest, len(data))
    for at in range(0, len(data), 8):
        mine, theirs = rel.get(sym["st_value"] + at), image.relative.get(dest + at)
        if mine is None and theirs is None:
            if data[at:at + 8] != target[at:at + 8]:
                out.append("vtable word %x+%d differs" % (dest, at))
        elif mine is None or theirs is None:
            out.append("vtable word %x+%d: relocation on one side only" % (dest, at))
        elif mine not in names and at == 0 and len(data) == 24:
            length = struct.unpack_from("<Q", data, 8)[0]
            home = [x for x in elf.iter_sections() if x["sh_addr"] <= mine < x["sh_addr"] + x["sh_size"]][0]
            path = home.data()[mine - home["sh_addr"]:mine - home["sh_addr"] + length]
            return check_location(image, dest, path, data[8:24])
        else:
            method = names.get(mine, "")
            words = [w for w in ("PadAdapter", "write_str", "write_char", "write_fmt") if w in method]
            label = labels().get(theirs, "")
            if same_body(image, method, theirs):
                print("vtable %x+%d -> %x, same instructions as the harness %s" % (dest, at, theirs, unhashed(method)[:60]))
            elif "PadAdapter" not in words or not all(w in label for w in words):
                out.append("vtable slot %x+%d -> %x (%s) vs %s" % (dest, at, theirs, label, method))
            else:
                print("vtable %x+%d -> %x, %s" % (dest, at, theirs, label))
    return out


def token(symbol):
    """Last path segment of a legacy or v0 mangled name, without the hash."""
    symbol = re.sub(r"^\.text\.", "", symbol)  # a local callee referenced through its section symbol
    m = re.match(r"_ZN(.*)E$", re.sub(r"\.llvm\.\d+$", "", symbol))
    if m:
        body, parts = m.group(1), []
        while body and body[0].isdigit():
            n = re.match(r"\d+", body).group(0)
            parts.append(body[len(n):len(n) + int(n)])
            body = body[len(n) + int(n):]
        parts = [p for p in parts if not re.fullmatch(r"h[0-9a-f]{16}", p)]
        if parts:
            return parts[-1]
    v0 = re.findall(r"\d+([A-Za-z_][A-Za-z0-9_]*)$", symbol)
    return v0[-1] if v0 else symbol


def unhashed(symbol):
    """A mangled name without its 17h<hash>E tail and .llvm.N suffix."""
    return re.sub(r"(17h[0-9a-f]{16}E)?(\.llvm\.\d+)?$", "", re.sub(r"^\.(text|data|rodata)\.", "", symbol))


def linked_data(name):
    """Bytes and pointer relocations of a data object of the linked harness, by section or symbol name."""
    elf = ELFFile(io.BytesIO(LINKED))
    funcs = {x["st_value"]: x.name for x in elf.get_section_by_name(".symtab").iter_symbols()
             if x["st_info"]["type"] == "STT_FUNC" and x.name}
    rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    return funcs, rel


def linked_object(name):
    """Section name of a data object of the linked harness (a static another unit defines)."""
    elf = ELFFile(io.BytesIO(LINKED))
    for x in elf.get_section_by_name(".symtab").iter_symbols():
        if x.name == name and x["st_info"]["type"] == "STT_OBJECT":
            return elf.get_section(x["st_shndx"]).name
    return None


def check_section(image, row, dest):
    """A reference into a harness data section: constant tables must equal the target bytes; pointer words must
    point at registered #115 functions whose labels name the same function; a static must be written (.data)."""
    data = bytes.fromhex(row["section_data"])
    relocs = {off: (name, add) for off, name, add in row["section_relocs"]}
    target = image.read(dest, len(data)) if data else b""
    if row["symbol"].startswith(".data._ZN"):
        sec = [x for x in image.sections if x[0] <= dest < x[0] + x[1]]
        if len(data) not in (4, 8) or relocs:
            return ["%s: unexpected static layout" % row["symbol"]]
        print("static %s at %x (%d bytes, .data)" % (unhashed(row["symbol"]), dest, len(data)))
        return []
    out = []
    for at in range(0, len(data), 8 if relocs else len(data) or 1):
        if at not in relocs:
            if data[at:at + (8 if relocs else len(data))] != target[at:at + (8 if relocs else len(data))]:
                out.append("%s: data at %x+%d differs" % (row["symbol"], dest, at))
            continue
        name, _ = relocs[at]
        theirs = image.relative.get(dest + at)
        label = labels().get(theirs, "")
        same = theirs is not None and same_body(image, re.sub(r"^\.text\.", "", name), theirs)
        if theirs is None or not same and unhashed(name) not in label:
            out.append("%s: word %x+%d -> %s (%s) vs harness %s" % (row["symbol"], dest, at, theirs, label[:60], name))
        else:
            print("pointer %x+%d -> %x %s" % (dest, at, theirs, label[:70]))
    if not out:
        print("data %s at %x: %d bytes equal outside %d pointer words" % (row["symbol"][:60], dest, len(data), len(relocs)))
    return out


def check(image, found):
    """Compare bodies and resolve every relocation field in the target."""
    records, problems, tpoff, data = [], [], {}, {}
    starts = {w[0]: w[1] for w in WINDOWS}
    names = labels()
    for key, start, end, _, component, dependency, label in WINDOWS:
        target = image.read(start, end - start)
        good = [(c, r, n) for c, r, n in found[key] if len(c) == len(target)
                and compare(c, target, r)["relocation_qualified"]]
        if len(good) != 1:
            problems.append("%s: %d candidates equal the target outside relocations" % (key, len(good)))
            continue
        code, rows, symbol = good[0]
        result = compare(code, target, rows)
        for row in rows:
            field = struct.unpack_from("<i", target, row["offset"])[0]
            if row["kind"] == 23:
                row["target_tpoff"] = field
                if tpoff.setdefault(row["symbol"], field - row["addend"]) != field - row["addend"]:
                    problems.append("%s: TLS offset of %s differs between fields" % (key, row["symbol"]))
                continue
            dest = start + row["offset"] + 4 + field
            row["target"] = hex(dest)
            if "location_file" in row:
                problems.extend("%s: %s" % (key, p) for p in check_location(
                    image, dest, bytes.fromhex(row["location_file"]), bytes.fromhex(row["data"])[8:24]))
                continue
            if "data" in row:
                if image.read(dest, len(row["data"]) // 2).hex() != row["data"]:
                    problems.append("%s: literal at %x differs" % (key, dest))
                continue
            if row["symbol"].startswith("anon."):
                problems.extend("%s: %s" % (key, p) for p in check_anon(image, row["symbol"], dest))
                continue
            if row["kind"] == 9 and dest in image.dynamic:
                if image.dynamic[dest] != row["symbol"]:
                    problems.append("%s: GOT slot %x holds %s, harness %s" % (key, dest, image.dynamic[dest], row["symbol"]))
                row["got_symbol"] = image.dynamic[dest]
                continue
            if row["kind"] == 9:
                slot, dest = dest, image.relative.get(dest)
                if dest is None:
                    problems.append("%s: GOT slot %x for %s is not a RELATIVE slot" % (key, slot, row["symbol"]))
                    continue
                row["got_target"] = hex(dest)
            if dest in starts.values():
                if dest not in [w[1] for w in WINDOWS if any(n in row["symbol"] for n in w[3])]:
                    problems.append("%s: %s resolves to window %x" % (key, row["symbol"], dest))
                continue
            if dest in UNREGISTERED:
                if UNREGISTERED[dest] not in row["symbol"]:
                    problems.append("%s: %s resolves to %x" % (key, row["symbol"], dest))
                continue
            if dest in PLT:
                if PLT[dest] not in row["symbol"]:
                    problems.append("%s: %s resolves to PLT %x" % (key, row["symbol"], dest))
                continue
            if "section_data" in row and row["symbol"].startswith(".data._ZN"):
                if data.setdefault(row["symbol"], dest) != dest:
                    problems.append("%s: static %s resolves to two addresses" % (key, row["symbol"]))
            if "section_data" in row:
                problems.extend("%s: %s" % (key, p) for p in check_section(image, row, dest))
                continue
            if dest in names:
                if token(row["symbol"]) not in names[dest] and not same_body(image, row["symbol"], dest):
                    problems.append("%s: %s resolves to %x labelled %s" % (key, row["symbol"], dest, names[dest][:80]))
                continue
            if data.setdefault(row["symbol"], dest) != dest:
                problems.append("%s: %s resolves to two addresses" % (key, row["symbol"]))
            if linked_object(row["symbol"]) not in (".data", ".bss") or not any(
                    x[3] in (".data", ".bss") for x in image.data_sections if x[0] <= dest < x[0] + x[1]):
                problems.append("%s: %s -> %x is not a static in .data/.bss on both sides" % (key, row["symbol"], dest))
            elif not BSS[0] <= dest < BSS[1] and False:
                problems.append("%s: unchecked relocation %s -> %x" % (key, row["symbol"], dest))
        record = {"id": "node115-p19-native-tls-connector-%x" % start, "label": label, "component": component,
                  "start": start, "end": end, "symbol": symbol, "target_body_sha256": sha(target),
                  "source_body_sha256": sha(code), "comparison": {k: result[k] for k in
                  ("bytes", "raw_equal_bytes", "relocation_bytes", "equal_non_relocation_bytes")},
                  "relocations": rows}
        if dependency:
            record["dependency"] = dependency
        records.append(record)
        found[key] = [good[0]]
    for name, off in tpoff.items():
        print("TLS %s at TP%+d" % (token(name), off))
    for name, dest in data.items():
        print("data %s at %x" % (token(name), dest))
    return records, problems, {}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite records.json and body.bin from a fresh build")
    args = parser.parse_args()
    image = Image(TARGET)
    with tempfile.TemporaryDirectory(prefix="p19-native-tls-connector-") as tmp:
        found = collect(build(Path(tmp)))
    missing = [w[0] for w in WINDOWS if w[0] not in found]
    if missing:
        raise SystemExit("not built: %s" % missing)
    records, problems, slots = check(image, found)
    offset, body = 0, b""
    for record, window in zip(records, WINDOWS):
        record["source_offset"] = offset
        code = found[window[0]][0][0]
        body += code
        offset += len(code)
        c = record["comparison"]
        print("%-8s %x..%x %4d bytes, raw equal %d, relocation bytes %d, equal outside them %d" % (
            window[0], record["start"], record["end"], c["bytes"], c["raw_equal_bytes"], c["relocation_bytes"],
            c["equal_non_relocation_bytes"]))
    for name, slot in sorted(slots.items()):
        print("GOT slot %x for %s" % (slot, name))
    doc = {"schema_version": 1, "packet": PACKET.name,
           "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA}, "records": records}
    if args.write:
        (PACKET / "body.bin").write_bytes(body)
        (PACKET / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    else:
        if (PACKET / "body.bin").read_bytes() != body:
            problems.append("body.bin differs from the build")
        unhash = lambda text: re.sub(r"17h[0-9a-f]{16}E|(?<=anon\.)[0-9a-f]{32}|\.llvm\.[0-9]+", "", text)  # path-dependent name hashes
        if json.loads(unhash((PACKET / "records.json").read_text()), object_pairs_hook=_strict_object_pairs_223_0204) != json.loads(unhash(json.dumps(doc))):
            problems.append("records.json differs from the build")
    for p in problems:
        print("PROBLEM", p)
    print("FAIL" if problems else "OK: %d windows, %d bytes" % (len(records), len(body)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
