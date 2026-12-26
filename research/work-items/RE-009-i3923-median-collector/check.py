"""Recompile the price/stake collector twice. No target code or probe is run."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
spec = importlib.util.spec_from_file_location("collector_step", ITEMS / "RE-009-i3923-abci-dec24-vote-step/verify.py")
step = importlib.util.module_from_spec(spec)
spec.loader.exec_module(step)
step.START, step.SIZE, step.TABLES = 0x3D6C790, 1033, []
step.NAME = r"spec_from_iter_nested.*5Price.*5Stake.*9from_iter"
step.FUNCTIONS = [
    (r"9find_leaf$", 0x35BE880, "btree6search"),
    (r"16binary_search_by", 0x4553FD0, "VecDeque::binary_search_by"),
    (r"^_rjem_malloc$", 0x6355830, "_rjem_malloc"),
    (r"7reserve21do_reserve_and_handle", 0x43BD910, "do_reserve_and_handle"),
    (r"7raw_vec12handle_error$", 0x141E264, "handle_error"),
    (r"^_rjem_sdallocx$", 0x635DE30, "_rjem_sdallocx"),
]
need, sha = step.need, step.sha


def build(path):
    probe = path / "probe"
    shutil.copytree(ITEMS / "RE-009-i3923-abci-dec25-weighted-median/probe", probe)
    shutil.copyfile(HERE / "collector.rs", probe / "lib.rs")
    home, target = path / "cargo-home", path / "target"
    home.mkdir()
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(target),
               CARGO_INCREMENTAL="0", RUSTFLAGS="-C symbol-mangling-version=v0")
    env.setdefault("RUSTUP_HOME", subprocess.check_output(["rustup", "show", "home"], text=True).strip())
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "-q",
                    "--lib", "--manifest-path", str(probe / "Cargo.toml"), "--", "-C", "save-temps",
                    "-C", "relocation-model=pie"], env=env, check=True)
    return step.extract(sorted((target / "release/deps").glob("weighted_median-*.rcgu.o")))


def place(node, body):
    """Resolve calls by object role and GOT addend before reading the target body."""
    import re

    got, _, size, _ = next(s for s in node.sections if s[3] == ".got")
    placed = bytearray(body["code"])
    fields = []
    for r in body["relocations"]:
        off, kind, symbol = r["offset"], r["kind"], r["symbol"]
        need(r["width"] == 4 and r["addend"] == -4 and placed[off:off + 4] == bytes(4), "RELA field")
        if symbol == "_Unwind_Resume":
            dest = step.base.UNWIND_PLT
        else:
            matches = [va for pattern, va, _ in step.FUNCTIONS if re.search(pattern, symbol)]
            need(len(matches) == 1, "unknown call role")
            dest, = matches
        if kind == 9:
            slots = [p for p, value in node.dynamic.items() if got <= p < got + size and value == dest]
            need(len(slots) == 1, "unique GOT slot")
            to, = slots
            need(placed[off-2:off] == b"\xff\x15", "indirect call")
        else:
            need(kind == 4 and placed[off-1] == 0xe8, "direct call")
            to = dest
        struct.pack_into("<i", placed, off, to + r["addend"] - (step.START + off))
        fields.append(dict(offset=off, kind=kind, destination=dest, reference=to))
    need(len(fields) == 9, "call count")
    return bytes(placed), fields


def replay(node, windows, body):
    placed, fields = place(node, body)
    target, _, score, links = step.compare(node, windows, body)
    need(placed == target, "placed body")
    parent = json.loads((ITEMS / "RE-009-i3923-abci-dec25-weighted-median/records.json").read_bytes())["records"][0]
    caller = node.read(parent["start"], parent["end"] - parent["start"])
    need(sha(caller) == parent["target_body_sha256"], "median caller")
    call, = [l["offset"] for l in parent["links"] if l.get("function") == step.START]
    need(caller[call-1] == 0xe8 and parent["start"] + call + 4 + struct.unpack_from("<i", caller, call)[0]
         == step.START, "median call")
    report = dict(target_sha256=step.base.NODE_SHA, start=step.START, end=step.START + step.SIZE,
                  caller=parent["start"] + call - 1, source_sha256=sha(body["code"]),
                  placed_sha256=sha(placed), raw_equal_before=score["raw_equal_bytes"],
                  unrelocated_equal=score["equal_non_relocation_bytes"], raw_equal_after=len(placed),
                  placements=fields, links=links, relocations=[])
    return placed, report


def stored():
    body = json.loads((HERE / "object.json").read_bytes())
    return dict(body, code=(HERE / "object.bin").read_bytes(), lsda=bytes.fromhex(body["lsda"]))


def check(rebuild=False):
    node, windows = step.base.Node(), step.base.registry_labels()
    body = stored()
    placed, report = replay(node, windows, body)
    need(placed == (HERE / "placed.bin").read_bytes(), "stored placement")
    need(report == json.loads((HERE / "comparison.json").read_bytes()), "comparison record")
    if rebuild:
        with tempfile.TemporaryDirectory() as tmp:
            first, second = (build(Path(tmp) / name) for name in ("first", "repeat"))
        need(first == second, "independent builds")
        need(all(first[k] == body[k] for k in ("code", "lsda", "arms")), "object bytes")
        # Symbol disambiguators may differ by build path. Check all roles again.
        need(replay(node, windows, first) == (placed, report), "rebuilt placement")
    return report


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    info = check(parser.parse_args().rebuild)
    print("0x3d6c790:", info["raw_equal_before"], "->", info["raw_equal_after"],
          "raw-equal bytes,", len(info["placements"]), "calls, exception table equal")
