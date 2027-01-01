#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x4203000 with the node.

  --build [--generate]  build set_leverage.rs twice in the netting crate and check (or with --generate write)
                        bodies.bin and windows.json; a control form must differ
  --verify              check the committed files against node #115 (default)

The crate and its build come from RE-007-risk-netting-115 through the verify.py of RE-007-node115-risk-position-close.
All bytes outside relocation fields must be equal, and every relocation field must refer to the
expected destination (FIELDS). bodies.bin holds the object code as compiled. MIT.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
REL = HERE.relative_to(ROOT).as_posix()
TARGET = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LABEL = ("Set the margin table and the leverage of a position, which is made if missing; an isolated one that stays "
         "isolated keeps its raw amount ({:#x})")
CONTROL = ("    if matches!(old, Leverage::Isolated { .. }) {\n", "    if let Leverage::Isolated { .. } = row.leverage {\n")

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

# symbol part, destination: function start, ("got", callee), ("data", bytes) in the node's .rodata,
# or ("loc", file, line, column)
FIELDS = [("5entry17h", 0x3CD25C0), ("perp_default_leverage", 0x420ADB0), ("insert_entry", 0x3708E80),
          ("insert_mut", 0x4546900), ("6resize17h", 0x4206F70), ("15update_leverage", 0x44831A0),
          ("", ("data", b"Out of bounds access")), ("", ("loc", b"base/src/l1_map/entry.rs", 64, 17)),
          ("expect_failed", ("got", 0x1680BD0)),
          ("", ("loc", b"l1/src/perp_meta.rs", 163, 38)), ("unwrap_failed", ("got", 0x1680C10))]
COPIES = [(0x4203000, 0x420331E, FIELDS)]


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Target:
    def __init__(self):
        self.data = (ROOT / TARGET).read_bytes()
        if sha(self.data) != TARGET_SHA256:
            raise ValueError("target SHA-256 mismatch")
        self.sections = list(sections(self.data))
        self.text = next(s for s in self.sections if s["name"] == ".text")
        _, fdes, _ = fde_extents(self.data)
        self.ends = dict((f["start"], f["end"]) for f in fdes if f["section"] == ".text")

    def body(self, start, end):
        at = self.text["offset"] + start - self.text["address"]
        return self.data[at:at + end - start]

    def read(self, address, size):
        for s in self.sections:
            if s["name"] not in ("", ".bss", ".tbss") and s["address"] and s["address"] <= address < s["address"] + s["size"]:
                at = s["offset"] + address - s["address"]
                return s["name"], self.data[at:at + size]
        return "?", b""

    def relative(self):
        """Addends of the relative relocations, by slot address."""
        table = next(s for s in self.sections if s["name"] == ".rela.dyn")
        raw = self.data[table["offset"]:table["offset"] + table["size"]]
        return dict((o, a) for o, i, a in struct.iter_unpack("<QQq", raw) if i & 0xFFFFFFFF == 8)


def builds():
    """The body and relocations of two builds, and of the control form."""
    spec = importlib.util.spec_from_file_location(
        "position_close", ROOT / "research/work-items/RE-007-node115-risk-position-close/verify.py")
    base = importlib.util.module_from_spec(spec)
    os.chdir(ROOT)
    spec.loader.exec_module(base)
    base.SPECS = [dict(name="set_leverage")]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp).resolve()
        subprocess.run(base.CARGO + ["--target-dir", str(tmp)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        dep = tmp / "release/deps"
        deps = ["-L", f"dependency={dep}"]
        for lib in ("indexmap", "leverage_update_sink"):
            rlib, = dep.glob(f"lib{lib}-*.rlib")
            deps += ["--extern", f"{lib}={rlib}"]
        store = base.create(tmp / "netting")
        crate = store.parent
        if not (crate / "l1/src/perp_meta.rs").exists():
            shutil.copy(base.PERP_META, crate / "l1/src/perp_meta.rs")
        text = store.read_text()
        at = text.index(base.ANCHOR)
        ours = (HERE / "set_leverage.rs").read_text()
        if ours.count(CONTROL[0]) != 1:
            raise ValueError("control anchor")
        result = []
        for name, source in (("one", ours), ("two", ours), ("control", ours.replace(*CONTROL))):
            code, rows = base.build(crate, deps, tmp / name, text[:at] + source + text[at:])["set_leverage"]
            result.append(dict(body=code, relocations=[dict(offset=r["offset"], kind=r["type"], addend=r["addend"], width=4,
                                                            symbol=re.sub(r"[.]llvm[.][0-9]+$", "", r["symbol"])) for r in rows]))
        return result


def check_fields(target, rows, copy):
    """Each relocation field of the node must refer to what the rebuilt symbol stands for."""
    start, end, fields = COPIES[copy]
    slots, body = target.relative(), target.body(start, end)
    if len(rows) != len(fields):
        raise ValueError(f"{len(rows)} relocation fields, expected {len(fields)}")
    for row, (part, want) in zip(rows, fields):
        at = row["offset"]
        dest = start + at + struct.unpack_from("<i", body, at)[0] - row["addend"]
        ok = part in row["symbol"]
        if isinstance(want, int):
            ok &= dest == want and dest in target.ends
        elif want[0] == "got":
            ok &= slots.get(dest) == want[1] and want[1] in target.ends
        elif want[0] == "data":
            ok &= target.read(dest, len(want[1])) == (".rodata", want[1])
        else:
            size, line, column = struct.unpack("<QII", target.read(dest + 8, 16)[1])
            ok &= (target.read(slots[dest], size)[1], line, column) == want[1:]
        if not ok:
            raise ValueError(f"field +{at:#x} {row['symbol']} -> {dest:#x}, expected {part} {want}")


def check(target, body, rows, copy):
    start, end, _ = COPIES[copy]
    if target.ends.get(start) != end:
        raise ValueError("FDE extent differs")
    result = compare(body, target.body(start, end), rows)
    if not result["relocation_qualified"]:
        raise ValueError(f"differences outside relocations at {result['non_relocation_difference_offsets']}")
    check_fields(target, rows, copy)
    return result


def documents(target, func):
    windows, equal = [], []
    for copy, (start, end, _) in enumerate(COPIES):
        equal.append(check(target, func["body"], func["relocations"], copy)["raw_equal_bytes"])
        windows.append(dict(
            id=f"node115-i3908-set-leverage-{start:x}", label=LABEL.format(start), component="assets",
            target="node115", start=start, end=end, target_body_sha256=sha(target.body(start, end)),
            source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=0, length=len(func["body"]),
                        body_sha256=sha(func["body"])),
            source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .eh_frame FDE vs whole STT_FUNC of the rebuild (rustc 1.95.0), equal lengths",
            evidence=f"{REL}/windows.json",
            relocations=dict(path=f"{REL}/windows.json", pointer=["relocations", 0])))
    return dict(schema_version=1, work_item=HERE.name, target_sha256=TARGET_SHA256, bodies_sha256=sha(func["body"]),
                windows=windows, relocations=[func["relocations"]], raw_equal_bytes=equal)


def verify(target=None, bodies=None):
    target = target or Target()
    doc = json.loads((HERE / "windows.json").read_text())
    bodies = (HERE / "bodies.bin").read_bytes() if bodies is None else bodies
    if sha(bodies) != doc["bodies_sha256"] or len(doc["windows"]) != len(COPIES):
        raise ValueError("bodies.bin digest mismatch")
    results = []
    for copy, (start, end, _) in enumerate(COPIES):
        window, result = doc["windows"][copy], check(target, bodies, doc["relocations"][0], copy)
        if (window["start"], window["end"], window["source"]["body_sha256"], window["target_body_sha256"]) != (
                start, end, sha(bodies), sha(target.body(start, end))) or result["raw_equal_bytes"] != doc["raw_equal_bytes"][copy]:
            raise ValueError("windows.json differs")
        results.append(result)
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    target = Target()
    if args.build:
        one, two, control = builds()
        if one != two:
            raise ValueError("two builds differ")
        text = json.dumps(documents(target, one), indent=1, sort_keys=True) + "\n"
        if args.generate:
            (HERE / "bodies.bin").write_bytes(one["body"])
            (HERE / "windows.json").write_text(text)
        if (HERE / "bodies.bin").read_bytes() != one["body"] or (HERE / "windows.json").read_text() != text:
            raise ValueError("build differs from the committed bodies.bin / windows.json")
        print("two builds reproduce bodies.bin", sha(one["body"]))
        result = compare(control["body"], target.body(*COPIES[0][:2]), control["relocations"])
        if result["relocation_qualified"]:
            raise ValueError("the control form matches")
        print("control form (tag of the row tested in place): differences at", result["non_relocation_difference_offsets"])
    for (start, _, names), r in zip(COPIES, verify(target)):
        print(f"{start:#x} {r['bytes']} B equal outside relocations, raw-equal {r['raw_equal_bytes']}, "
              f"{len(names)} relocation fields bound")


if __name__ == "__main__":
    main()
