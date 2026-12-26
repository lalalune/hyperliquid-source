"""RE-001. Verify node #115 EMA admission, weight, fused update and quotient witnesses."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
cadence = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-cadence/verify.py"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

Build, read_at, rel32 = (cadence[k] for k in ("Build", "read_at", "rel32"))
UPDATE = 0x5a72580
CHRONO = {
    0x5a725e8: (0x64e0f78, 0x162a9a0, "9NaiveTime22overflowing_add_signed"),
    0x5a72653: (0x64e0aa0, 0x16290d0, "9NaiveDate8add_days"),
    0x5a72718: (0x64e0fc0, 0x162a290, "13NaiveDateTime21signed_duration_since"),
}


def body(im, start):
    return read_at(im, start, im.exact_fde(start)[1] - start)


def check(im):
    def expect(a, raw, why):
        require(read_at(im, a, len(raw)) == raw, why)

    def call(a, slot, value):
        expect(a, b"\xff\x15", "indirect call")
        require(rel32(im, a + 2) == slot and im.relative().get(slot) == value, "GOT")

    for a, parent in [(0x514fa60, 0x514ef40), (0x514ff68, 0x514ef40),
                      (0x57d51a8, 0x57d4af0), (0x57d532f, 0x57d4af0)]:
        expect(a, b"\xe8", "caller")
        require(im.fde(a)[0] == parent and rel32(im, a + 1) == UPDATE, "caller")
    # Last word of each timestamp. Both lower bounds are strict. Equality
    # with the previous accepted time is allowed to reach the arithmetic.
    for a, opcode, accept in [(0x5a725b4, 0x77, 0x5a725c3), (0x5a726b3, 0x77, 0x5a726c2),
                              (0x5a726e4, 0x73, 0x5a726f3)]:
        expect(a, bytes([opcode, accept - a - 2, 0xe9]), "cutoff")
        require(rel32(im, a + 3) == 0x5a7285c, "return")
    expect(0x5a725de, bytes.fromhex("ba1e000000"), "interval")
    require(rel32(im, 0x5a7268a) == 0x4679d0 and rel32(im, 0x5a72691) == 0x4679d8
            and rel32(im, 0x5a72698) == 0x4679d4, "fallback")
    expect(0x4679d0, struct.pack("<III", 0x7fffd6de, 86399, 999999999), "maximum")
    for a, (slot, dest, _) in CHRONO.items():
        call(a, slot, dest)
    for a, expected in [(0x5a726fb, 1.), (0x5a7274f, 1e9), (0x5a72763, float("inf")),
                        (0x5a727a4, -0.), (0x5a727b2, 1.)]:
        expect(rel32(im, a), struct.pack("<d", expected), "constant")
    call(0x5a727a8, 0x64e0fc8, None)
    (kind, addend, index), = [(k, add, i) for a, k, add, i in im.relocations() if a == 0x64e0fc8]
    sym = im.named[".dynsym"]
    off, = struct.unpack_from("<I", im.blob, sym["offset"] + index * 24)
    val = im.named[".dynstr"]["address"] + off
    require((kind, addend) == (6, 0), "import")
    expect(val, b"exp\0", "import")
    call(0x5a72832, 0x64e0fd0, 0x63f0210)
    require(rel32(im, 0x63f0217) == 0x64ffe00 and im.relative()[0x64ffe00] == 0x63f06a0
            and rel32(im, 0x63f06b6) == 0x63f0690 and rel32(im, 0x63f06c3) == 0x63f0680, "dispatch")
    expect(0x63f0680, bytes.fromhex("c4e2f1a9c2c3"), "FMA3")
    expect(0x63f0690, bytes.fromhex("c4e3f96bc210c3"), "FMA4")
    for a, msg, line, col in [(0x5a728b5, b"assertion failed: decay <= 1.", 41, 13),
                              (0x5a329bf, b"assertion failed: self.denom > 0.", 58, 13),
                              (0x5a305c1, b"assertion failed: self.denom > 0.", 58, 13)]:
        expect(rel32(im, a+3), msg, "assertion")
        expect(a+14, b"\xbe" + struct.pack("<I", len(msg)), "message size")
        require(im.location(rel32(im, a+10), im.relative()) == ("base/src/ema_tracker.rs", line, col),
                "location")
        call(a+19, 0x64df730, 0x1680e60)
    for a in (0x5a328de, 0x5a302a3):
        expect(a, b"\x7b", "ordered zero")
    require(digest(body(im, UPDATE)) == "75832160add7c8dff56a4b0f2eaf1a31679c49646fdab38e8f70c47649715677",
            "update")


def record(im, directory):
    check(im)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    traces = []
    for a in (UPDATE, 0x5a327a0, 0x5a30130, 0x63f0210, 0x63f06a0, 0x63f0680, 0x63f0690):
        raw = body(im, a)
        ops = list(md.disasm(raw, a))
        require(b"".join(ins.bytes for ins in ops) == raw, "partial disassembly")
        traces.append(dict(start=a, size=len(raw), sha256=digest(raw),
                           instructions=[[hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str]
                                         for ins in ops]))
    obj, = directory.glob("emaprobe.emaprobe.*rcgu.o")
    build = Build(obj.read_bytes())
    name = cadence["unique"](build, "7observe17h")
    code, masks = build.functions[name]
    refs = [label for _, _, _, (label, _, _) in build.operands(".text." + name)]
    require("exp" in refs and "fma" in refs, "arithmetic")
    libraries = [Build(obj.read_bytes()) for obj in sorted(directory.glob("emaprobe.chrono-*rcgu.o"))]
    results = []
    for call, (slot, address, marker) in CHRONO.items():
        symbol, = [ref for ref in refs if marker in ref]
        (own, fields), = [lib.functions[symbol] for lib in libraries if symbol in lib.functions]
        target = body(im, address)
        require(len(own) == len(target), "Chrono size")
        metrics = compare(own, target, fields)
        require(metrics["relocation_qualified"], "Chrono body")
        results.append(dict(call=call, slot=slot, destination=address, symbol=symbol,
                            target_sha256=digest(target), source_hex=own.hex(),
                            relocations=fields, comparison=metrics))
    require(len(code) != len(body(im, UPDATE)), "reassess update")
    return dict(target_sha256=SHA256, capstone=capstone.__version__, traces=traces,
                chrono=results, unmatched=dict(symbol=name, size=len(code), source_hex=code.hex(),
                                               relocations=masks, target_size=len(body(im, UPDATE))))


def controls(im):
    im.blob = bytearray(im.blob)
    for a, why in [(0x514fa61, "caller"), (0x5a725b4, "cutoff"), (0x5a726b3, "cutoff"),
                   (0x5a726e4, "cutoff"), (0x5a725df, "interval"), (0x4679d0, "maximum"),
                   (0x5a7271a, "GOT"), (0x458d50, "constant"), (0x5a727aa, "GOT"),
                   (0x5a72834, "GOT"), (0x63f0682, "FMA3"), (0x63f0692, "FMA4"),
                   (0x5a328de, "ordered zero"), (0x5a302a3, "ordered zero"),
                   (0x466da7, "assertion"), (0x5a72843, "update")]:
        pos = im.offset(a)
        im.blob[pos] ^= 1
        try:
            check(im)
        except ValueError as exc:
            require(str(exc) == why, f"unexpected rejection at {a:#x}: {exc}")
        else:
            raise ValueError(f"accepted corruption at {a:#x}")
        finally:
            im.blob[pos] ^= 1
    print("Rejected 16 mutations of gates, operands, arithmetic, assertions and readers.")


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Build c', '0x162a9a0 354 bytes, relocation-qualified', '0x16290d0 556 bytes, relocation-qualified', '0x162a290 411 bytes, relocation-qualified', 'Update unmatched 799 versus 846', 'Rejected 16 mutations of gates, operands, arithmetic, assertions and readers.', 'Build d', '0x162a9a0 354 bytes, relocation-qualified', '0x16290d0 556 bytes, relocation-qualified', '0x162a290 411 bytes, relocation-qualified', 'Update unmatched 799 versus 846', 'Rejected 16 mutations of gates, operands, arithmetic, assertions and readers.', '     Running tests/ema.rs (work/foundation-wave20-integrated/test-liner/debug/deps/ema-17a8a9999241e800)', '', 'running 5 tests', 'test both_cutoffs_are_exclusive_and_thirty_seconds_can_cross_midnight ... ok', 'test elapsed_weight_and_decay_use_the_same_fractional_span ... ok', 'test old_time_rejected_but_equal_time_runs_the_arithmetic ... ok', 'test fused_numerator_retains_the_roundoff_after_cancellation ... ok', 'test negative_or_nonfinite_quotients_preserve_prior_weight ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'node115-base 58 passed, 0 failed']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


if __name__ == "__main__":
    if validation_txt_exact_mismatch((HERE / 'validation.txt').read_text().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image()
    doc = record(image, args.directory)
    for item in doc["chrono"]:
        print(f"{item['destination']:#x} {item['comparison']['bytes']} bytes, relocation-qualified")
    print("Update unmatched", doc["unmatched"]["size"], "versus", doc["unmatched"]["target_size"])
    controls(image)
    data = json.dumps(doc, indent=2) + "\n"
    path = HERE / "records.json"
    if args.save:
        path.write_text(data)
    else:
        require(data == path.read_text(), "different evidence")
