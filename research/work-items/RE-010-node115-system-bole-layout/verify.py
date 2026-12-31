"""RE-010 #3924. Complete SystemBole entry bodies, Linux x86-64 #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-node115-evm-handlers"
SPEC = importlib.util.spec_from_file_location("evm56", BASE / "verify.py")
evm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evm)
d = evm.d
require = d.require
SOURCE = evm.ROOT / "src/action-dispatch/src/system_bole.rs"
EXPECTED = {"central": (0x2c0ba40, 1372), "direct": (0x29491d0, 284), "timed": (0x543a8a0, 284)}


def inputs():
    # Keep the original admission prefix, ABI callees and other CGU users.
    main = (BASE / "main.rs").read_text()
    start = main.index("#[repr(C)]\npub struct BoleInput")
    end = main.index("#[repr(C)]\npub struct Bole {")
    main = main[:start] + "mod system_bole;\nuse system_bole::{BoleInput, Guard};\n" + main[end:]
    start = main.index("#[inline(always)]\nfn convert")
    end = main.index("#[inline(always)]\nfn change")
    main = main[:start] + (HERE / "send.rs").read_text() + main[end:]
    return {"main.rs": main.encode(), "system_bole.rs": SOURCE.read_bytes(),
            "other.rs": (evm.BASE / "ad_val_ref/src/other.rs").read_bytes()}


def check(crate, family, body, target, refs):
    va, size = EXPECTED[family]
    require(len(body) == len(target) == size, "extent")
    evm.bole_difference(body, family == "central", False)
    wanted = evm.expected(crate, family, 56)
    source_ops = evm.operands(body, 0)
    require(len(source_ops) == len(refs) == len(wanted), "operand count")
    linked = bytearray(body)
    for ref, (marker, kind, dest), (pos, operand) in zip(refs, wanted, source_ops.items(), strict=True):
        require(ref["offset"] == pos and ref["kind"] == kind == operand[0]
                and ref["width"] == 4 and ref["addend"] == -4
                and marker in ref["symbol"] and body[pos:pos+4] == bytes(4), "relocation")
        struct.pack_into("<i", linked, pos, dest + ref["addend"] - (va + pos))
    require(bytes(linked) == target, "linked body")
    metrics = d.compare(body, target, refs)
    require(metrics["relocation_qualified"], "non-relocation mismatch")
    return metrics


def verify(rebuild=False, write=False):
    image = d.read_target(d.NODE.read_bytes())
    entries = evm.entries(image)
    evm.check_sites(image)
    path, code = HERE / "records.json", HERE / "rebuilt.hex"
    if rebuild or write:
        compiler = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
        require(compiler.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in compiler, "compiler")
        evm.inputs = inputs
        objects = evm.compile_handlers(None)
        require(objects == evm.compile_handlers(None), "repeat build")
        print(compiler.strip())
        print("two independent rustc builds agree")
    else:
        saved = json.loads(path.read_text())
        data = bytes.fromhex(code.read_text())
        objects = {}
        for row in saved["records"]:
            off = row["source_offset"]
            objects[row["crate"], row["root"]] = (
                row["symbol"], data[off:off+row["length"]], row["relocations"])
    old = json.loads((BASE / "records.json").read_text())
    raw, records = bytearray(), []
    print("node115", d.SHA)
    for crate, family, index, root in evm.roots():
        if index != 56:
            continue
        va, call, variant = entries[family, index]
        require((va, variant) == (EXPECTED[family][0], "system_bole"), "switch")
        _, end = image.exact_fde(va)
        off = image.offset(va)
        target = image.blob[off:off + end - va]
        symbol, body, refs = objects[crate, root]
        metrics = check(crate, family, body, target, refs)
        prior, = [r for r in old["records"] if r["start"] == va]
        require(prior["target_body_sha256"] == d.digest(target), "baseline")
        diff = prior["comparison"]["non_relocation_difference_offsets"]
        print(f"{family} {va:#x}..{end:#x} raw {metrics['raw_equal_bytes']}/{len(body)}, "
              f"{len(refs)} checked relocations, non-relocation differences {len(diff)} -> 0")
        records.append(dict(crate=crate, root=root, symbol=symbol, family=family, switch_call=call,
                            start=va, end=end, file_offset=off, target_body_sha256=d.digest(target),
                            source_offset=len(raw), length=len(body), source_body_sha256=d.digest(body),
                            prior_non_relocation_differences=diff, relocations=refs,
                            destinations=[a for _, _, a in evm.expected(crate, family, index)],
                            comparison=metrics))
        raw.extend(body)
    packet = dict(target_sha256=d.SHA, flags=evm.FLAGS, cargo=evm.CARGO, dynamic=evm.slots(image),
                  compiler="rustc 1.95.0 LLVM 22.1.2", capstone=d.capstone.__version__,
                  harness_sha256={p: d.digest((evm.BASE/p).read_bytes()) for p in evm.INPUTS},
                  source_sha256={p: d.digest(b) for p, b in inputs().items()}, records=records)
    for out, text in [(path, json.dumps(packet, indent=2, sort_keys=True) + "\n"),
                      (code, "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n")]:
        if write:
            out.write_text(text)
        require(text == out.read_text(), out.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.rebuild, args.write)
