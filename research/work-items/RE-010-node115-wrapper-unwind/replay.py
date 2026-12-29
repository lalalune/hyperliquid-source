"""RE-010 #3924. Check the unwind records of the 180 timed and recording wrapper builds."""
import argparse
from collections import Counter
from contextlib import contextmanager
import hashlib
import struct
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT/"tools"))
import unwind_compare_115 as uw
import x86_115 as X

require = uw.require


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Capture:
    """Read the native objects before an individual verifier releases its build directory."""
    def __init__(self, rows):
        self.keys = {(r["symbol"], r["source_body_sha256"]) for r in rows}
        self.names = {k[0] for k in self.keys}
        self.results = {}

    @contextmanager
    def TemporaryDirectory(self, **kwargs):
        with tempfile.TemporaryDirectory(**kwargs) as folder:
            yield folder
            path = Path(folder)
            pattern = "full.o.lto.main.main.*.rcgu.o" if (path/"full.o").exists() else "*.rcgu.o"
            for p in sorted(path.glob(pattern)):
                data = p.read_bytes()
                if not data.startswith(b"\x7fELF"):
                    continue
                obj = uw.Object(data)
                for names, section, offset, size in obj.functions():
                    for name in self.names.intersection(names):
                        code, fields = obj.body(section, offset, size)
                        key = (name, sha(code))
                        if key in self.keys:
                            frame = obj.frame(section, offset)
                            require(frame and frame["range"] == size, "object FDE")
                            value = (code, fields, frame)
                            require(self.results.setdefault(key, value) == value, "ambiguous frame")


def wave(number, img, target):
    prefix = "RE-010-node115-timed-recording-"
    directory = ITEMS / (prefix + ("account-" if number == 1 else "") + f"wrappers-wave{number}")
    spec = importlib.util.spec_from_file_location(f"wave{number}", directory/"verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    stored = json.loads((directory/"records.json").read_bytes())
    capture = Capture(stored["records"])
    # Wave 5 delegates compilation to wave 4. Replace only the imported module's
    # directory context, leaving its input generation, rustc and verification unchanged.
    builder = module.W4 if number == 5 else module
    builder.tempfile = capture
    blob, report, _ = module.build_all(img)
    require(report["target_sha256"] == stored["target_sha256"] == uw.SHA256, "image")
    require(sha(blob) == stored["rebuilt_sha256"], "archive")
    rows = []
    for old, row in zip(stored["records"], report["records"], strict=True):
        for k in ("start", "end", "symbol", "index", "copy", "source_body_sha256", "target_body_sha256"):
            require(old[k] == row[k], k)
        start, size, pos = row["start"], row["size"], row["source_offset"]
        code, fields, have = capture.results[row["symbol"], row["source_body_sha256"]]
        require(code == blob[pos:pos+size], "compiled bytes")
        raw = target.body(start, size)
        require(sha(raw) == row["target_body_sha256"] and uw.same_code(code, fields, raw), "code")
        want = target.frame(start)
        require(want and want["range"] == size and start + size == row["end"], "target FDE")
        cause = uw.cause(have, want)
        require(cause == "equal" or
                (cause == "padding" and have["cfa"] == want["cfa"] + bytes(4) and
                 uw.differences(have, want) == ["cfa"]), "unexpected frame difference")
        require(want["personality"] == "rust_eh_personality" and
                want["filters"] == {1: (-1,)} and not want["types"], "exception specification")
        for key in ("cie", "cfa", "lsda"):
            damaged = dict(want)
            data = want[key]
            damaged[key] = bytes([data[0] ^ 1]) + data[1:]
            require(key in uw.differences(have, damaged), "missed " + key)
        edges = cleanup(row, want, raw)
        for _, _, pad, call, _, _, _ in edges:
            damaged = bytearray(raw)
            damaged[call+1] ^= 1
            reject(row, want, damaged, "PLT32")
            bad = [(lo, n, lp+1 if lp == pad else lp, action) for lo, n, lp, action in want["sites"]]
            reject(row, dict(want, sites=bad), raw, "exception save")
        rows.append(dict(wave=number, index=row["index"], copy=row["copy"], va=hex(start),
                         symbol=row["symbol"], source=sha(code), target=sha(raw), result=cause,
                         edges=edges, compiled=have, original=want))
    print(number, len(rows), Counter(r["result"] for r in rows), flush=True)
    return rows



DOUBLE = {7, 10, 13, 32, 42, 43, 44, 48, 51, 59, 79, 82, 88, 90}


def dest(raw, va, at):
    return va + at + 4 + struct.unpack_from("<i", raw, at)[0]


def reject(row, frame, raw, reason):
    try:
        cleanup(row, frame, raw)
    except ValueError as exc:
        require(str(exc) == reason, "unexpected control failure")
    else:
        raise ValueError("missed " + reason)


def cleanup(row, frame, raw):
    """Follow both LSDA edges, through the drop call to panic-in-cleanup or resume."""
    start, index = row["start"], row["index"]
    fields = {f["offset"]: f for f in row["relocations"]}
    sites = frame["sites"]
    double = index in DOUBLE
    require(len(sites) == (7 if double else 5), "site count")
    pads = {}
    resume, = [off for off, f in fields.items() if f["symbol"] == "_Unwind_Resume"]
    require(raw[resume-4:resume] == bytes.fromhex("4889dfe8") and
            dest(raw, start, resume) == 0x63f0a50, "unwind PLT")
    for lo, length, pad, action in sites:
        hi = lo + length
        require(0 <= lo < hi <= len(raw), "site bounds")
        if not pad:
            require(not action, "empty pad")
            continue
        off = hi - 4
        require(raw[off-1] == 0xe8 and lo <= off-1 and off in fields and
                sum(lo <= p < hi for p in fields) == 1, "protected call")
        field = fields[off]
        callee = dest(raw, start, off)
        require(field["target_va"] == callee and field["kind"] == 4, "PLT32")
        require(lo not in pads, "duplicate site")
        pads[lo] = (callee, off-1, hi, pad, action, field["symbol"])
    require(len(pads) == (4 if double else 2), "pad count")
    edges = []
    for callee, site, _, pad, action, name in pads.values():
        if action:
            continue
        require(callee in (0x51d26b0, 0x5551140) and
                ("insert_key17h" if callee == 0x51d26b0 else "check117h") in name, "role")
        require(raw[pad:pad+3] == bytes.fromhex("4889c3"), "exception save")
        drop, call, end, panic, spec, symbol = pads[pad+3]
        require(spec == 1 and "BTreeMap" in symbol and "4drop17h" in symbol and
                drop == (0x51b1980 if index == 10 and callee == 0x51d26b0 else 0x524d480), "drop")
        require(raw[panic:panic+2] == b"\xff\x15" and dest(raw, start, panic+2) == 0x64df4c0
                and "panic_in_cleanup" in fields[panic+2]["symbol"], "second failure")
        if raw[end] == 0xeb:
            end += 2 + struct.unpack_from("<b", raw, end+1)[0]
        require(end == resume-4, "resume join")
        edges.append([site, hex(callee), pad, call, hex(drop), panic, resume-1])
    require(sorted(e[1] for e in edges) == (["0x51d26b0"] if double else []) + ["0x5551140"],
            "cleanup coverage")
    return edges


def main(write):
    img, target = X.load_image(), uw.load_target()
    require(img.relative()[0x64df4c0] == 0x1680cab, "panic slot")
    rows = []
    for i in range(1, 6):
        rows.extend(wave(i, img, target))
    rows.sort(key=lambda r: int(r["va"], 16))
    require(len(rows) == len({r["va"] for r in rows}) == 180, "unique VAs")
    require({(r["copy"], r["index"]) for r in rows} ==
            {(c, i) for c in ("timed", "recording") for i in range(92) if i not in (11, 24)}, "scope")
    for a, b in zip(rows, rows[1:]):
        require(a["original"]["start"] + a["original"]["range"] <= b["original"]["start"], "overlap")
    for r in rows:
        if r["result"] != "equal":
            print(r["copy"], r["index"], r["va"], r["result"])
    print("node115", uw.SHA256)
    print(len(rows), "FDEs", sum(r["original"]["range"] for r in rows), "bytes",
          len({r["source"] for r in rows}), "distinct compiler bodies")
    print(sum(len(r["original"]["lsda"]) for r in rows), "LSDA bytes",
          sum(len(r["original"]["sites"]) for r in rows), "sites",
          sum(len(r["edges"]) for r in rows), "cleanup paths")
    print("Rejected", len(rows)*3, "CIE, frame program and LSDA mutations")
    print("Rejected", sum(len(r["edges"]) for r in rows), "each of drop redirects and shifted pads")
    data = dict(target_sha256=uw.SHA256, rows=rows)
    encoded = json.dumps(data, default=bytes.hex, separators=(",", ":")).replace('},{"wave":', '},\n{"wave":') + "\n"
    output = HERE/"frames.json"
    if write:
        output.write_text(encoded, encoding="utf-8")
    require(output.read_text(encoding="utf-8") == encoded, "frame evidence drift")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
