#!/usr/bin/env python3
"""Check the stake-weighted median of node #115 (0x41f9720) against compiled Rust.

Comparison, records and flags are those of RE-009-i3923-abci-dec24-vote-step/verify.py: --rebuild, --self-test, --write.
Nothing compiled here, and no captured binary, is ever executed.
"""
import copy
import importlib.util
import os
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("vote_step_for_median", HERE.parent / "RE-009-i3923-abci-dec24-vote-step/verify.py")
step = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(step)
need = step.need

LOCATION = 0x6487460  # place given to the overflow report
PLACE = (b"l1/src/qtys/mod.rs", 835, 1)
FUNCTIONS = [
    (r"^_rjem_malloc$", 0x6355830, "_rjem_malloc"),
    (r"^_rjem_sdallocx$", 0x635DE30, "_rjem_sdallocx"),
    (r"far_stakes$", 0x4224130, "Current stake by active owner"),
    # No byte window on 2026-12-25. The probe's body for it differs, see the README.
    (r"21spec_from_iter_nested\w+9from_iter", 0x3D6C790, None),
    (r"far_overflow$", 0x4524E40, "overflow_event::overflow_event"),
    (r"8IntoIter\w+10dying_next", 0x3905690, "IntoIter<K,V,A>::dying_next"),
    (r"9smallsort25insertion_sort_shift_left", 0x4373190, "insertion_sort_shift_left"),
    (r"6stable14driftsort_main", 0x36E5F40, "driftsort_main"),
    (r"13drop_in_place\w+3Map\w+7Address\w+5Stake", 0x4233B70, "drop_in_place"),
    (r"7raw_vec12handle_error$", 0x141E264, "handle_error"),
    (r"9panicking16panic_in_cleanup$", 0x1680CAB, "panic_in_cleanup"),
]
shared_destination = step.destination


def destination(node, windows, row, value, seen):
    if row["symbol"].startswith(".data.rel.ro..Lanon"):
        need(row["kind"] == 2 and value == LOCATION, "overflow place")
        length, line, column = struct.unpack("<QII", node.read(value + 8, 16))
        need((node.read(node.dynamic[value], length), line, column) == PLACE, "overflow place")
        return {"location": value}
    return shared_destination(node, windows, row, value, seen)


def build(out):
    home = out / "cargo-home"
    home.mkdir(parents=True)
    env = {**os.environ, "CARGO_HOME": str(home), "CARGO_TARGET_DIR": str(out / "target"), "CARGO_INCREMENTAL": "0",
           "RUSTFLAGS": "-C symbol-mangling-version=v0"}
    env.setdefault("RUSTUP_HOME", subprocess.run(["rustup", "show", "home"], capture_output=True, text=True,
                                                check=True).stdout.strip())
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "-q", "--lib", "--manifest-path",
                    str(HERE / "probe/Cargo.toml"), "--", "-C", "save-temps", "-C", "relocation-model=pie"],
                   env=env, check=True, capture_output=True)
    need(not list(home.glob("registry/cache/*/*.crate")) and not list(home.glob("registry/src/*/*")), "registry used")
    return step.extract(sorted((out / "target/release/deps").glob("weighted_median-*.rcgu.o")))


def controls(node, windows, original):
    def rejects(name, reason, change=lambda b: None, start=None):
        body = copy.deepcopy(original)
        change(body)
        try:
            step.compare(node, windows, body, start)
        except ValueError as error:
            need(reason in str(error), "%s: wrong reason: %s" % (name, error))
            print("rejected:", name)
            return
        raise ValueError("control accepted: " + name)

    def flip(at, field="code"):
        def change(body):
            data = bytearray(body[field])
            data[at] ^= 1
            body[field] = bytes(data)
        return change

    def exchange(a, b):
        def change(body):
            rows = [next(r for r in body["relocations"] if r["symbol"].endswith(end)) for end in (a, b)]
            rows[0]["symbol"], rows[1]["symbol"] = rows[1]["symbol"], rows[0]["symbol"]
        return change

    def rename(body):
        next(r for r in body["relocations"] if r["symbol"].endswith("far_stakes"))["symbol"] = "far_elsewhere"

    code = original["code"]
    halve = code.index(b"\x49\xd1\xed")
    rejects("the halving of the total", "bytes differ", flip(halve + 1))
    rejects("one bit of the row size", "bytes differ", flip(code.index(b"\x49\xc1\xe6\x04") + 3))
    rejects("one bit of the frame size", "bytes differ", flip(code.index(b"\xb8\x00\x00\x00")))
    rejects("one relocated bit", "nonzero RELA", flip(original["relocations"][0]["offset"]))
    rejects("one exception table bit", "exception table", flip(8, "lsda"))
    rejects("missing exception table", "exception table presence", lambda b: b.update(lsda=b""))
    rejects("stakes and overflow report exchanged", "destination", exchange("far_stakes", "far_overflow"))
    rejects("allocation and release exchanged", "destination", exchange("_rjem_malloc", "_rjem_sdallocx"))
    rejects("unknown callee", "symbol role", rename)
    rejects("short body", "object extent", lambda b: b.update(code=b["code"][:-1]))
    rejects("shifted start", "not an FDE start", start=step.START + 1)
    rejects("start of a callee", "FDE extent", start=0x4224130)


def setup():
    step.HERE, step.REL = HERE, HERE.relative_to(step.ROOT).as_posix()
    step.SHARD = step.ROOT / "research/byte-windows/fp-abci-3923-dec25-weighted-median.json"
    step.START, step.SIZE, step.NAME, step.TABLES = 0x41F9720, 1012, r"^weighted_median$", []
    step.WINDOW_ID = "node115-abci-3923-dec25-weighted-median-%x"
    step.LABEL = "Stake-weighted median of the validators' prices (0x41f9720)"
    step.FUNCTIONS, step.destination, step.build, step.controls = FUNCTIONS, destination, build, controls


setup()

if __name__ == "__main__":
    step.main()
