# SPDX-License-Identifier: MIT
"""RE-008 #3926. Compare the relocatable observer, its inputs and its unwind."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
import unwind_compare_115 as u
import x86_115 as x

START = 0x5A72580
END = 0x5A728CE
# Object offset -> (GOT slot, symbol fragment, relative destination or dynamic import).
CALLS = {
    0x06A: (0x64E0F78, "NaiveTime22overflowing_add_signed", 0x162A9A0),
    0x0D5: (0x64E0AA0, "NaiveDate8add_days", 0x16290D0),
    0x19A: (0x64E0FC0, "NaiveDateTime21signed_duration_since", 0x162A290),
    0x22A: (0x64E0FC8, "exp", "exp"),
    0x2B4: (0x64E0FD0, "fma", 0x63F0210),
    0x34A: (0x64DF730, "4core9panicking5panic", 0x1680E60),
}
# PC32 fields. Base, object size and interior offset. All three pointers
# into the calendar maximum must name one 12-byte definition.
DATA = {
    0x10A: (0x4679D0, 12, 0),
    0x111: (0x4679D0, 12, 8),
    0x118: (0x4679D0, 12, 4),
    0x17B: (0x4592B0, 8, 0),
    0x1CF: (0x458D50, 8, 0),
    0x1E3: (0x459010, 8, 0),
    0x224: (0x4559C0, 16, 0),
    0x232: (0x4592B0, 8, 0),
    0x338: (0x466DA7, 29, 0),
    0x33F: (0x63FDC20, 24, 0),
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(control=None):
    (ROOT / "work").mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="ema-", dir=ROOT / "work"))
    # Cargo incorporates path dependencies outside the workspace into symbol
    # hashes. Stage all three locked crates inside it so two checkouts produce
    # identical symbol names as well as identical code and data.
    vendors = ["node115-base/vendor/chrono-0.4.38", "node-runtime/vendor/autocfg-1.5.1",
               "node-runtime/vendor/num-traits-0.2.19"]
    exclude = []
    for path in vendors:
        dest = "vendor/" + Path(path).name
        exclude.append(dest)
        shutil.copytree(ROOT / "src" / path, out / dest)
    for part in ("base", "cons", "."):
        package = HERE / part
        dest = out / part
        shutil.copytree(package / "src", dest / "src")
        manifest = (package / "Cargo.toml").read_text()
        prefix = "" if part == "." else "../"
        for path in vendors:
            manifest = manifest.replace(prefix + "../../../src/" + path, prefix + "vendor/" + Path(path).name)
        if part == ".":
            manifest = manifest.replace("[workspace]", "[workspace]\nexclude = " + json.dumps(exclude, sort_keys=True))
        (dest / "Cargo.toml").write_text(manifest)
    shutil.copyfile(HERE / "Cargo.lock", out / "Cargo.lock")
    if control:
        file, old, new = control
        source = (out / file).read_text()
        need(source.count(old) == 1, "control input")
        (out / file).write_text(source.replace(old, new))
    subprocess.run([
        "cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
        "--message-format", "short", "--manifest-path", str(out / "Cargo.toml"),
        "--target-dir", str(out / "build"), "--bin", "latency-sample", "--",
        "-Csave-temps", "-Cllvm-args=-import-instr-limit=100", "-Clinker=true",
    ], cwd=out, check=True, env=dict(os.environ, CARGO_INCREMENTAL="0", CARGO_NET_OFFLINE="true"))
    return out / "build/release/deps"


def function(objects, pattern):
    return one([(obj, name, sec, at, size) for obj in objects
                for names, sec, at, size in obj.functions()
                for name in names if re.fullmatch(pattern, name)], "function " + pattern)


def one(rows, what):
    need(len(rows) == 1, f"{what}: expected one, got {len(rows)}")
    return rows[0]


def data_object(objects, obj, index, length):
    name = obj.symbol(index)
    _, _, sec, offset, size = obj.syms[index]
    if sec == 0:
        # LLVM exports the fallback in the base object and imports it in cons.
        obj, sec, offset, size = one([
            (peer, sh, pos, n) for peer in objects
            for sym, _, sh, pos, n in peer.syms if sh and peer.text(sym) == name
        ], "definition " + name)
    need(size in (0, length), "object size")
    raw = obj.section(sec)[offset:offset + length]
    need(len(raw) == length, "short data object")
    return obj, sec, offset, raw


def extract(folder):
    files = [f for crate in ("base", "cons", "chrono")
             for f in folder.glob(f"latency_sample*.{crate}.*.rcgu.o")]
    objects = [u.Object(f.read_bytes()) for f in sorted(files)]
    obj, name, sec, begin, size = function(objects, r"_ZN4cons3ema8TimedEma7observe17h[0-9a-f]{16}E")
    body, fields = obj.body(sec, begin, size)
    need(begin == 0 and len(body) == size == END - START, "observer extent")
    need(sorted(fields) == [(k, 4) for k in sorted(CALLS | DATA)], "observer relocation spans")
    rows = []
    helpers = []
    compiled = body
    for offset, (kind, sym, addend) in sorted(obj.relocations(sec).items()):
        symbol = obj.symbol(sym)
        row = dict(offset=offset, kind=kind, addend=addend, symbol=symbol)
        if offset in DATA:
            _, length, _ = DATA[offset]
            owner, section, pos, raw = data_object(objects, obj, sym, length)
            row["content"] = raw.hex()
            if offset == 0x33F:
                # Location: &str, line, column. Resolve its own R_X86_64_64.
                reloc = owner.relocations(section)[pos]
                need(reloc[0] == 1 and reloc[2] == 0, "location path relocation")
                count = int.from_bytes(raw[8:16], "little")
                _, _, _, path = data_object(objects, owner, reloc[1], count)
                row["file"] = path.decode()
        elif "chrono" in symbol:
            peer, _, sh, start, length = function(objects, re.escape(symbol))
            code, spans = peer.body(sh, start, length)
            relocs = [dict(offset=k-start, kind=t, addend=a, symbol=peer.symbol(j))
                      for k, (t, j, a) in sorted(peer.relocations(sh).items()) if start <= k < start + length]
            need(sorted(spans) == [(r["offset"], 4) for r in relocs], "chrono spans")
            helpers.append(dict(symbol=symbol, offset=len(compiled), length=length,
                                fields=relocs, sha256=sha(code)))
            compiled += code
        rows.append(row)
    frame = obj.frame(sec, begin)
    unwind = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items() if k != "start"}
    return compiled, dict(symbol=name, fields=rows, unwind=unwind, helpers=helpers,
                          body_sha256=sha(body), target_sha256=x.SHA256)


class Target:
    def __init__(self):
        self.elf = u.load_target()
        self.image = x.Image(self.elf.data)
        self.body = self.elf.body(START, END - START)
        self.frame = self.elf.frame(START)
        self.slots = {slot: (kind, addend, index) for slot, kind, addend, index in self.image.relocations()
                      if slot in {spec[0] for spec in CALLS.values()} or slot == DATA[0x33F][0]}

    def at(self, va, size):
        offset = self.image.offset(va)
        return self.image.blob[offset:offset + size]

    def slot(self, address):
        kind, addend, index = self.slots[address]
        if kind == 8 and index == 0:
            return addend
        need(kind == 6 and addend == 0, "import relocation")
        offset = self.image.named[".dynsym"]["offset"] + index * 24
        name = self.image.named[".dynstr"]["offset"] + struct.unpack_from("<I", self.image.blob, offset)[0]
        return self.image.blob[name:self.image.blob.index(b"\0", name)].decode()


def check(target, compiled, record, verbose=False):
    body = compiled[:END - START]
    need(record["target_sha256"] == x.SHA256, "target digest")
    need(re.fullmatch(r"_ZN4cons3ema8TimedEma7observe17h[0-9a-f]{16}E", record["symbol"]), "observer symbol")
    need(target.image.exact_fde(START) == (START, END) and len(body) == END - START, "observer extent")
    fields = record["fields"]
    need([r["offset"] for r in fields] == sorted(CALLS | DATA), "field list")
    result = bp.compare(body, target.body, fields)
    need(result["relocation_qualified"] and result["non_relocation_bytes"] == 782, "fixed bytes")
    need(sha(body) == record["body_sha256"], "object digest")
    frame = record["unwind"].copy()
    for key in ("cie", "cfa"):
        frame[key] = bytes.fromhex(frame[key])
    need(u.cause(frame, target.frame) == "equal", "unwind")
    cursor = len(body)
    helper_count = 0
    data_symbols = {}
    for row in fields:
        k, addend, symbol = row["offset"], row["addend"], row["symbol"]
        need(body[k:k + 4] == bytes(4), "object field")
        # At an x86 PC32 field P the linked displacement is S + A - P.
        resolved = START + k + struct.unpack_from("<i", target.body, k)[0] - addend
        if k in CALLS:
            slot, fragment, dest = CALLS[k]
            need((row["kind"], addend) == (9, -4), "call relocation")
            need(resolved == slot and target.slot(slot) == dest, "GOT binding")
            if fragment.startswith("Naive"):
                need(symbol.startswith("_ZN6chrono") and fragment in symbol, "calendar call")
                helper = record["helpers"][helper_count]
                helper_count += 1
                size = target.elf.frame(dest)["range"]
                need((helper["symbol"], helper["length"], helper["offset"]) == (symbol, size, cursor),
                     "calendar identity")
                code = compiled[cursor:cursor + size]
                cursor += size
                need(sha(code) == helper["sha256"], "calendar object digest")
                stats = bp.compare(code, target.elf.body(dest, size), helper["fields"])
                need(stats["relocation_qualified"], "calendar body")
                if verbose:
                    print(f"{fragment} {dest:#x} {size} bytes, {stats['non_relocation_bytes']} fixed")
            elif fragment == "4core9panicking5panic":
                need(symbol.startswith("_RNv") and symbol.endswith(fragment), "panic binding")
            else:
                need(symbol == fragment, "math binding")
        else:
            base, size, interior = DATA[k]
            need((row["kind"], addend, resolved) == (2, interior - 4, base), "data binding")
            need(symbol == data_symbols.setdefault(base, symbol), "repeated data symbol")
            raw = bytes.fromhex(row["content"])
            captured = target.at(base, size)
            if k == 0x33F:
                need(raw[:8] == bytes(8) and raw[8:] == captured[8:], "location record")
                length, line, col = struct.unpack("<QII", raw[8:])
                path = row["file"].encode()
                need(len(path) == length and target.at(target.slot(base), length) == path
                     and (path, line, col) == (b"base/src/ema_tracker.rs", 41, 13), "location path")
            else:
                need(raw == captured, "data content")
        if verbose:
            print(f"+{k:#05x} kind {row['kind']} A={addend} base={resolved:#x} {symbol}")
    need(cursor == len(compiled) and helper_count == len(record["helpers"]) == 3, "object boundaries")
    if verbose:
        print("observer", result["bytes"], "raw", result["raw_equal_bytes"],
              "fixed", result["equal_non_relocation_bytes"], "relocation bytes", result["relocation_bytes"])
        print("unwind equal, CIE", len(frame["cie"]), "CFA", len(frame["cfa"]), "LSDA", frame["lsda"])
    return result


def controls(target, compiled, record):
    # Re-hash changes to the object to test the comparison behind the digest.
    def reject(code, doc, reason):
        try:
            check(target, code, doc)
        except ValueError as error:
            need(str(error) == reason, str(error))
        else:
            raise ValueError("missed " + reason)

    for i in (0, 0x1FD, 0x34A - 2):
        changed = bytearray(compiled)
        changed[i] ^= 1
        doc = dict(record, body_sha256=sha(changed[:END - START]))
        reject(changed, doc, "fixed bytes")
    reject(compiled[:-1], record, "calendar object digest")
    for index, row in enumerate(record["fields"]):
        doc = copy.deepcopy(record)
        doc["fields"][index]["addend"] += 1
        reject(compiled, doc, "data binding" if row["offset"] in DATA else "call relocation")
        changed = bytearray(compiled)
        changed[row["offset"]] ^= 1
        reject(changed, dict(record, body_sha256=sha(changed[:END - START])), "object field")
    for k in DATA:
        doc = copy.deepcopy(record)
        row = next(r for r in doc["fields"] if r["offset"] == k)
        value = bytearray.fromhex(row["content"])
        value[-1] ^= 1
        row["content"] = value.hex()
        reject(compiled, doc, "location record" if k == 0x33F else "data content")
    doc = copy.deepcopy(record)
    next(r for r in doc["fields"] if r["offset"] == 0x22A)["symbol"] = "fma"
    reject(compiled, doc, "math binding")
    for i in range(len(bytes.fromhex(record["unwind"]["cfa"]))):
        doc = copy.deepcopy(record)
        cfa = bytearray.fromhex(doc["unwind"]["cfa"])
        cfa[i] ^= 1
        doc["unwind"]["cfa"] = cfa.hex()
        reject(compiled, doc, "unwind")
    print("rejected 3 opcode flips, truncation, 16 addends, 16 field writes, 10 data edits, exp/fma swap, 64 CFA edits")


def source_controls(target):
    for name, control in [
        ("short circuit", ("base/src/ema_tracker.rs", "q.is_finite() & (q", "q.is_finite() && (q")),
        ("allow deadline", ("cons/src/ema.rs", "if now <= end.0", "if now < end.0")),
    ]:
        folder = build(control)
        objects = [u.Object(f.read_bytes()) for f in folder.glob("latency_sample*.cons.*.rcgu.o")]
        obj, _, sec, at, size = function(objects, r"_ZN4cons3ema8TimedEma7observe17h[0-9a-f]{16}E")
        if name == "short circuit":
            need(size == 791, "short circuit did not reproduce the mismatch")
            print(name, size, "bytes")
        else:
            body, spans = obj.body(sec, at, size)
            need(size == len(target.body) and sorted(spans) == [(k, 4) for k in sorted(CALLS | DATA)],
                 "deadline comparison extent")
            diffs = [i for i, (a, b) in enumerate(zip(body, target.body))
                     if a != b and not any(p <= i < p + width for p, width in spans)]
            need(diffs == [249, 288, 298, 307], "deadline control")
            print(name, size, "bytes, fixed differences", diffs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rebuild", action="store_true")
    mode.add_argument("--write", action="store_true")
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    binary, records = HERE / "bodies.bin", HERE / "records.json"
    if args.rebuild or args.write:
        code, doc = extract(build())
    else:
        code, doc = binary.read_bytes(), json.loads(records.read_text())
    target = Target()
    check(target, code, doc, verbose=True)
    if args.controls:
        controls(target, code, doc)
        if args.rebuild or args.write:
            source_controls(target)
    if args.write:
        binary.write_bytes(code)
        records.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    if args.rebuild:
        need(code == binary.read_bytes() and doc == json.loads(records.read_text()), "fresh objects differ")


if __name__ == "__main__":
    main()
