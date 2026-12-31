"""RE-008 #3926. Rebuild the 304-byte consensus Block clone at 0x2e32e60 and verify 0-diff match.

Default: verify the committed rebuilt.bin and records.json against node #115 (no compiler needed).
--rebuild: compile source/ twice with rustc 1.95.0, verify determinism and committed files, and
           run negative controls (codegen-units=16 and split u64+u32 layout).
--write: rebuild and write rebuilt.bin and records.json.
"""
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
import importlib.util
_BIND_SPEC = importlib.util.spec_from_file_location(
    "_consensus_signing_bindings_verify",
    HERE.parent / "RE-008-node115-consensus-signing-bindings" / "verify.py",
)
if _BIND_SPEC is None or _BIND_SPEC.loader is None:
    raise RuntimeError("missing RE-008-node115-consensus-signing-bindings/verify.py")
_BIND_MOD = importlib.util.module_from_spec(_BIND_SPEC)
_BIND_SPEC.loader.exec_module(_BIND_MOD)
Object, Target, SHA, check, sha = _BIND_MOD.Object, _BIND_MOD.Target, _BIND_MOD.SHA, _BIND_MOD.check, _BIND_MOD.sha

START, SIZE = 0x2e32e60, 1133
PATTERN = r"node\.\.Block\$u20\$as\$u20\$core\.\.clone\.\.Clone\$GT\$5clone17h"
PC32, PLT32, GOTPCREL = 2, 4, 9
ROLES = [
    ("_rjem_malloc", 0x64df480),
    ("memcpy", 0x64df508),
    ("_rjem_sdallocx", 0x64df4a0),
    ("raw_vec12handle_error", 0x64df498),
    ("6option13unwrap_failed", 0x64df830),
    ("panic_in_cleanup", 0x64df4c0),
    ("clone_subtree", 0x2467470),
    ("vec_deque..VecDeque", 0x24ed2b0),
    ("rules..Tc$u20$as$u20$core..clone..Clone$GT$5clone", 0x2e30150),
    ("drop_in_place$LT$rules..Tc$GT$", 0x2df8f70),
    ("_Unwind_Resume", 0x63f0a50),
    ("anon.", 0x64304c0),
]


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def must(cond, msg):
    if not cond:
        raise RuntimeError(str(msg))


def rustc():
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    m = re.search(r"commit-hash: (\S+)", subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True))
    must(m is not None, "could not parse rustc +1.95.0 commit hash")
    commit = m.group(1)
    return [
        "rustc", "+1.95.0",
        f"--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/{commit}",
        "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin",
    ]


def commands(units):
    r = rustc()
    return [
        r + ["-Ccodegen-units=1", "--crate-type=rlib", "--crate-name=rules", "--out-dir=out", "rules.rs"],
        r + [
            "--crate-type=bin", "--crate-name=node", "-Csave-temps", f"-Ccodegen-units={units}",
            "--extern=rules=out/librules.rlib", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all",
            "--out-dir=out", "node.rs",
        ],
    ]


def build(units=1, node_override=None):
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp).resolve()
        for source in (HERE / "source").iterdir():
            shutil.copy(source, tmp / source.name)
        if node_override is not None:
            (tmp / "node.rs").write_text(node_override, encoding="utf-8")
        for args in commands(units):
            subprocess.run(args, check=True, cwd=tmp, capture_output=True)
        found = []
        for f in sorted((tmp / "out").glob("*.rcgu.o")):
            obj = Object(f.read_bytes())
            for name, kind, index, value, n in obj.syms:
                if kind == 2 and index and value == 0 and re.search(PATTERN, name):
                    found.append((name, obj.body(index)[:n], [r[:4] for r in obj.relocs(index)]))
        must(len(found) == 1, f"expected 1 Block::clone symbol, found {len(found)}")
        return found[0]


def role(symbol):
    hits = [dst for frag, dst in ROLES if frag in symbol]
    must(len(hits) == 1, f"ambiguous/unknown relocation role for {symbol}")
    return hits[0]


def compare(target, body, rows):
    actual = target.body(START)
    must(len(actual) == SIZE and len(body) == SIZE, f"extent mismatch: target={len(actual)} built={len(body)}")
    fields, resolved = [], 0
    for off, typ, add, symbol in rows:
        must(typ in (PC32, PLT32, GOTPCREL) and add == -4 and body[off:off + 4] == bytes(4), f"bad RELA at {off}")
        want = role(symbol)
        rel, = struct.unpack_from("<i", actual, off)
        got = START + off + 4 + rel
        ok = body[off - 2:off] == actual[off - 2:off] and got == want
        resolved += ok
        fields.append(dict(
            offset=off,
            type=typ,
            addend=add,
            width=4,
            symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
            expected_destination=hex(want),
            target_destination=hex(got),
            resolved=ok,
        ))
    masked = {i for f in fields for i in range(f["offset"], f["offset"] + 4)}
    differ = [i for i in range(SIZE) if i not in masked and body[i] != actual[i]]
    runs = []
    for i in differ:
        if runs and runs[-1][1] == i:
            runs[-1][1] = i + 1
        else:
            runs.append([i, i + 1])
    comp = dict(
        bytes=SIZE,
        relocation_field_bytes=len(masked),
        raw_equal_bytes=SIZE - len(masked) - len(differ),
        differing_bytes=len(differ),
        differing_runs=[[hex(a), b - a] for a, b in runs],
        relocations=len(fields),
        relocations_resolved=resolved,
        equal_outside_relocations=not differ,
    )
    return comp, fields, actual


def make_records(target, symbol, body, rows):
    comparison, fields, actual = compare(target, body, rows)
    must(comparison["equal_outside_relocations"], f"expected 0 differing bytes, got {comparison}")
    must(comparison["relocations_resolved"] == comparison["relocations"], "unresolved relocations")
    body_sha = sha(body)
    return dict(
        target_sha256=SHA,
        symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
        start=START,
        end=START + SIZE,
        source_offset=0,
        source_body_sha256=body_sha,
        relocations=len(fields),
        source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
        builds=[" ".join(c[c.index("--edition=2021"):]) for c in commands(1)],
        target_body_sha256=sha(actual),
        comparison=comparison,
        records=[dict(
            start=START,
            end=START + SIZE,
            source_offset=0,
            source_body_sha256=body_sha,
            relocations=fields,
        )],
    )


def controls(target, body, rows):
    base = compare(target, body, rows)[0]
    masked = {r[0] + k for r in rows for k in range(4)}
    n, actual = 0, target.body(START)
    for pos in range(SIZE):
        if pos in masked:
            continue
        changed = bytearray(body)
        changed[pos] ^= 0x40
        c = compare(target, bytes(changed), rows)[0]
        step = 1 if body[pos] == actual[pos] else (-1 if changed[pos] == actual[pos] else 0)
        must(c["differing_bytes"] == base["differing_bytes"] + step, f"control failed at {pos}")
        n += 1
    return n


def main(argv):
    target = Target()
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_226_0334) if (HERE / "records.json").exists() else None
    if "--rebuild" in argv or "--write" in argv:
        symbol, body, rows = build(1)
        again = build(1)
        must(again == (symbol, body, rows), "two fresh builds differed")
        rec = make_records(target, symbol, body, rows)
        _, wide, _ = build(16)
        must(len(wide) != SIZE, "codegen-units=16 control unexpectedly matched size")
        # Negative control: split u64+u32 declared after parent (the prior candidate layout)
        cand_node = (HERE.parent / "RE-008-node115-consensus-block-clone-candidate-2e32e60/source/node.rs").read_text(encoding="utf-8")
        _, cand_body, cand_rows = build(1, node_override=cand_node)
        cand_cmp, _, _ = compare(target, cand_body, cand_rows)
        must(cand_cmp["differing_bytes"] == 221, f"expected 221 differing bytes in prior candidate, got {cand_cmp['differing_bytes']}")
        rec["controls"] = dict(
            codegen_units_16=dict(
                codegen_units=16,
                bytes=len(wide),
                note="sixteen node units retain a Vec capacity check that #115 omits",
            ),
            split_u64_u32_after_parent=dict(
                bytes=len(cand_body),
                differing_bytes=cand_cmp["differing_bytes"],
                differing_runs=len(cand_cmp["differing_runs"]),
                note="splitting 0x110..0x11c into u64+u32 after parent reproduces the 221-byte candidate diff",
            ),
        )
        if "--write" in argv:
            (HERE / "rebuilt.bin").write_bytes(body)
            (HERE / "records.json").write_text(json.dumps(rec, indent=1) + "\n", encoding="utf-8")
            doc = rec
        must((HERE / "rebuilt.bin").read_bytes() == body and doc == rec, "committed body/records differ from rebuild")
        print(
            f"rebuild: deterministic across 2 builds, {sha(body)}; "
            f"controls: cgu16={len(wide)} bytes, split-u64+u32={cand_cmp['differing_bytes']} differing bytes"
        )

    must(doc is not None, "records.json missing")
    body = (HERE / "rebuilt.bin").read_bytes()
    rows = [
        (f["offset"], f["type"], f["addend"], f["symbol"] + "17h0000000000000000E")
        for f in doc["records"][0]["relocations"]
    ]
    must(sha(body) == doc["records"][0]["source_body_sha256"] == doc["source_body_sha256"], "rebuilt.bin digest")
    must(doc["relocations"] == len(rows), "top-level relocation count")
    comparison, _, actual = compare(target, body, rows)
    must(comparison == doc["comparison"] and sha(actual) == doc["target_body_sha256"], "comparison mismatch")
    must(comparison["equal_outside_relocations"], "expected equal outside relocations")
    must(comparison["differing_bytes"] == 0, "expected 0 differing bytes")
    must(comparison["relocations_resolved"] == 16, "expected 16/16 relocations resolved")
    n = controls(target, body, rows)
    c = comparison
    print(
        f"0x{START:x} consensus Block clone: {c['bytes']} bytes, {c['raw_equal_bytes']} raw-equal, "
        f"{c['differing_bytes']} bytes differ outside relocation fields in {len(c['differing_runs'])} runs, "
        f"{c['relocations_resolved']}/{c['relocations']} relocations reach the expected #115 destination"
    )
    print(f"{n} corruption controls passed")
    print("RESULT equal outside relocations")


if __name__ == "__main__":
    main(sys.argv[1:])
