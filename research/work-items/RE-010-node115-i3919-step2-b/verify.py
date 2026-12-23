#!/usr/bin/env python3
"""MIT. RE-010 #3919 · #115 OutcomeDeploy arms 4 and 6. Offline only."""
import io
import json
import platform
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

from build import HERE, REMAP, ROOT, SYMBOLS, WORK, builds, sha, unwind_inputs

sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records
from paths import ARMS, CALLERS, CLONE, HASH, compare_paths, x

BASE = "3cd8446c63d55ccd4a9908f5bf4388fc25984a79"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZES = {4: 335, 6: 325}
NAME = str(HERE.relative_to(ROOT))
LOCATION = 0x6493B48
FREE, PANIC, RESUME = 0x64DF4A0, 0x64DF620, 0x63F0A50


def history():
    data = subprocess.check_output(["git", "--no-lazy-fetch", "show",
                                    BASE + ":research/byte-windows/fp-risk.json"], cwd=ROOT)
    assert sha(data) == "22439250af55e14227876c8965693e887f577dcd54a0beb13bfeab67dfaf05f1"
    rows = json.loads(data)["windows"]
    result = {}
    for op, (start, *_) in ARMS.items():
        row, = [r for r in rows if r["start"] < start + SIZES[op] and r["end"] > start]
        assert (row["start"], row["end"], row["component"]) == (start, start + SIZES[op], "risk")
        assert row["label"].startswith("unmatched same-extent candidate")
        result[op] = row
    return result


def read(img, va, n):
    off = img.offset(va)
    return img.blob[off:off + n]


def witnesses(img):
    """Use references outside the two setters for every destination."""
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    result = []

    def check(owner, refs):
        start, end = img.exact_fde(owner)
        code = read(img, start, end - start)
        insns = {i.address: i for i in md.disasm(code, start)}
        assert sum(i.size for i in insns.values()) == len(code)
        for site, mnemonic, destination in refs:
            i = insns[site]
            assert i.mnemonic == mnemonic
            operand = i.operands[-1]
            if operand.type == cs.CS_OP_IMM:
                resolved = operand.imm
            else:
                assert operand.type == cs.CS_OP_MEM and operand.mem.base == cs.x86.X86_REG_RIP
                resolved = site + i.size + operand.mem.disp
            assert resolved == destination
            result.append([hex(start), hex(site), i.bytes.hex(), mnemonic, hex(destination)])

    for owner in CALLERS:
        assert img.exact_fde(owner) == (owner, owner + 8544)
        refs = []
        for op, (start, slot, call, _, _, _, lookup) in ARMS.items():
            anchor = owner + (0x10a7 if op == 4 else 0x1187)
            refs += [(owner + call - 20, "call", 0x64DF710), (owner + call, "call", slot),
                     (anchor, "call", HASH), (anchor + 16, "call", lookup)]
            assert img.relative()[slot] == start
        check(owner, refs)
    check(0x3C05BF0, [(0x3C05C63, "call", HASH), (0x3C05C73, "call", ARMS[4][-1]),
                      (0x3C05CF3, "call", FREE), (0x3C067F4, "lea", LOCATION),
                      (0x3C06804, "call", PANIC), (0x3C068B5, "call", RESUME)])
    check(0x3C093D0, [(0x3C09498, "call", HASH), (0x3C094A8, "call", ARMS[6][-1]),
                      (0x3C094B8, "jae", 0x3C09578), (0x3C09578, "lea", LOCATION),
                      (0x3C09588, "call", PANIC)])
    check(CLONE, [(0x141E76E, "call", 0x64DF480), (0x141E785, "call", 0x64DF508)])
    for slot, dest in ((FREE, 0x635DE30), (PANIC, 0x1680CBF), (0x64DF480, 0x6355830),
                       (0x64DF710, CLONE), (0x64EFA28, 0x5CAD7B0)):
        assert img.relative()[slot] == dest
        img.exact_fde(dest)
    elf = ELFFile(io.BytesIO(img.blob))
    stub = read(img, RESUME, 6)
    assert stub[:2] == b"\xff\x25"
    unwind = RESUME + 6 + struct.unpack_from("<i", stub, 2)[0]
    for section, slot, kind, name in ((".rela.plt", unwind, 7, "_Unwind_Resume"),
                                      (".rela.dyn", 0x64DF508, 6, "memcpy")):
        table = elf.get_section_by_name(section)
        info, = [info for a, info, _ in struct.iter_unpack("<QQq", table.data()) if a == slot]
        assert info & 0xffffffff == kind
        assert elf.get_section(table["sh_link"]).get_symbol(info >> 32).name == name
    assert img.location(LOCATION, img.relative()) == (REMAP + "/src/map.rs", 820, 30)
    return dict(sites=result, plt=stub.hex(), unwind_slot=hex(unwind),
                filename=hex(img.relative()[LOCATION]))


def bind(img, op, artifact):
    typ = "Outcome" if op == 4 else "Question"
    dests = {
        f"<indexmap::map::IndexMap<u64, exch::{typ}>>::hash::<u64>": (4, HASH),
        f"<indexmap::map::core::IndexMapCore<u64, exch::{typ}>>::get_index_of::<u64>": (4, ARMS[op][-1]),
        "_rjem_sdallocx": (9, FREE),
        "loc:" + REMAP + "/src/map.rs": (2, LOCATION),
        "core::panicking::panic_bounds_check": (9, PANIC),
        "_Unwind_Resume": (4, RESUME),
    }
    fields = artifact["relocations"]
    assert len(fields) == 9 and {r["role"] for r in fields} == set(dests)
    assert sum(r["role"] == "_rjem_sdallocx" for r in fields) == 4
    bindings = []
    for r in fields:
        kind, to = dests[r["role"]]
        assert (r["kind"], r["addend"], r["width"]) == (kind, -4, 4)
        if kind == 2:
            assert bytes.fromhex(r["data_hex"]) == read(img, to + 8, 16)
        bindings.append(dict(offset=r["offset"], to=to, addend=r["addend"]))
    return bindings


def place(code, va, bindings):
    buf = bytearray(code)
    for r in bindings:
        off = r["offset"]
        assert buf[off:off + 4] == bytes(4)
        struct.pack_into("<i", buf, off, r["to"] + r["addend"] - va - off)
    return bytes(buf)


def compare(code, va, bindings, target):
    linked = place(code, va, bindings)
    excluded = {i for r in bindings for i in range(r["offset"], r["offset"] + 4)}
    assert len(code) == len(target) and len(excluded) == 36
    raw = [i for i, (a, b) in enumerate(zip(code, target)) if a != b]
    remaining = [i for i, (a, b) in enumerate(zip(linked, target)) if a != b]
    assert remaining == sorted(set(raw) - excluded)
    return dict(raw_equal=len(target) - len(raw), raw_differences=raw,
                outside_equal=len(target) - 36 - len(remaining), placed_hex=linked.hex(),
                placed_equal=len(target) - len(remaining), placed_differences=remaining)


def controls(code, va, bindings, target):
    # Same comparator for opcode, data operand, RELA and extent controls.
    def rejected(body, rows):
        try:
            comparison = compare(body, va, rows, target)
        except (AssertionError, struct.error):
            return True
        return bool(comparison["placed_differences"])

    for i in range(len(code) * 8):
        mutant = bytearray(code)
        mutant[i // 8] ^= 1 << (i % 8)
        assert rejected(mutant, bindings)
    assert rejected(code[1:], bindings) and rejected(code[:-1], bindings)
    for i, row in enumerate(bindings):
        assert rejected(code, bindings[:i] + bindings[i + 1:])
        for field in ("to", "offset", "addend"):
            other = list(bindings)
            other[i] = dict(row, **{field: row[field] + 1})
            assert rejected(code, other)
    for source, other in ((ARMS[4 if len(code) == 335 else 6][-1],
                           ARMS[6 if len(code) == 335 else 4][-1]), (LOCATION, 0x644AC20)):
        assert rejected(code, [dict(r, to=other) if r["to"] == source else r for r in bindings])
    return dict(bit_flips=len(code) * 8, short=2, omitted=9, shifted=9, wrong_addend=9,
                wrong_destination=9, alternate_lookup=1, alternate_location=1)


def frames(img, frame, tmp, name, obj):
    a, b = [unwind_inputs(tmp / run / "release/deps" / obj, name) for run in ("a", "b")]
    assert a == b
    cie, fde, lsda = (bytearray.fromhex(a[k]) for k in ("cie", "fde", "lsda"))
    c, f, l = frame["cie"], frame["fde"], frame["lsda"]
    struct.pack_into("<i", cie, 19, 0x64EFA28 - (c + 19))
    struct.pack_into("<Ii", fde, 4, f + 4 - c, frame["start"] - (f + 8))
    struct.pack_into("<i", fde, 17, l - (f + 17))
    assert cie == read(img, c, 32) and fde == read(img, f, 72) and lsda == read(img, l, 16)
    return dict(addresses=frame, object=a, placed_cie=cie.hex(), placed_fde=fde.hex())


def evaluate(tmp, inputs, baseline, revision):
    history_rows = history()
    img = x.load_image(expected=SHA)
    refs = witnesses(img)
    fdes = eh_frame_records(img.blob, img.sections)[1]
    records, rows, placed = [], [], bytearray()
    for op, name in zip(ARMS, SYMBOLS, strict=True):
        va = ARMS[op][0]
        old = history_rows[op]
        a, b = baseline[name], revision[name]
        previous, raw = bytes.fromhex(a["raw"]), bytes.fromhex(b["raw"])
        assert sha(previous) == old["source"]["body_sha256"]
        assert previous == (ROOT / old["source"]["path"]).read_bytes()
        links = bind(img, op, b)
        assert links == bind(img, op, a)
        # Construct the candidate independently before reading this function.
        linked = place(raw, va, links)
        start, end = img.exact_fde(va)
        assert end - start == len(raw) == SIZES[op]
        target = read(img, va, end - start)
        assert sha(target) == old["target_body_sha256"]
        before = compare(previous, va, links, target)
        first = 0xbb if op == 4 else 0xb1
        assert before["placed_differences"] == list(range(first, first + 9))
        after = compare(raw, va, links, target)
        assert linked == target and not after["placed_differences"]
        negative = controls(raw, va, links, target)
        frame, = [r for r in fdes if r["start"] == start]
        unwind = frames(img, frame, tmp, name, b["object"])
        # Keep comparisons above exact. Only shorten the compiler path for display.
        for artifact in (a, b):
            for field in artifact["relocations"]:
                if field["kind"] == 2:
                    assert field["role"] == "loc:" + REMAP + "/src/map.rs"
                    field["role"] = "loc:indexmap/src/map.rs"
        records.append(dict(symbol=name, start=va, end=end, target_hex=target.hex(),
                            target_sha256=sha(target), baseline=a, revision=b, placements=links,
                            before=before, after=after, controls=negative, unwind=unwind))
        rows.append(dict(old, prior_candidate=old, relocations=None,
                         label=f"OutcomeDeploy {name} (0x{va:x}), all nine operands placed",
                         evidence=NAME + "/records.json",
                         boundary_basis="Complete #115 .text FDE and Rust STT_FUNC, three decoded GOT callers, same placed FDE and LSDA",
                         source=dict(path=NAME + "/placed.bin", encoding="binary", offset=len(placed),
                                     length=len(linked), body_sha256=sha(linked))))
        placed.extend(linked)
        print(f"{name} {va:#x}..{end:#x}: raw {before['raw_equal']} -> {after['raw_equal']}/{len(raw)}, "
              f"fixed {before['outside_equal']} -> {after['outside_equal']}/{len(raw)-36}, "
              f"placed {before['placed_equal']} -> {after['placed_equal']}/{len(raw)}")
        print("rejections", negative)
    print("18 RELAs placed, 2x72 FDE, 2x16 LSDA, shared 32-byte CIE agree")
    cases = compare_paths(img, tmp / "model")
    return {"placed.bin": bytes(placed), "candidates.json": dict(schema_version=1, windows=rows),
            "records.json": dict(base=BASE, target_sha256=SHA, inputs=inputs, witnesses=refs, functions=records),
            "paths.json": dict(target_sha256=SHA, **cases)}


def portable(raw):
    """Rename only the directory-dependent disambiguators in displayed labels."""
    data = json.loads(raw)
    seen = {}

    def canonical(match):
        value = match.group()
        return f"<{seen.setdefault(value, len(seen))}>"

    for function in data["functions"]:
        for variant in ("baseline", "revision"):
            entry = function[variant]
            entry["object"] = re.sub(r"(?<=exch\.exch\.)[a-f0-9]{16}(?=-cgu\.)",
                                     canonical, entry["object"])
            for field in entry["relocations"]:
                field["symbol"] = re.sub(
                    r"(?<=Cs)[a-zA-Z0-9]+(?=_(?:8indexmap|4exch))"
                    r"|(?<=anon\.)[a-f0-9]{32}(?=\.)|(?<=\.llvm\.)[0-9]+$",
                    canonical, field["symbol"])
    return data


def save(outputs, record):
    for name, data in outputs.items():
        if not isinstance(data, bytes):
            data = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()
        path = HERE / name
        if record:
            path.write_bytes(data)
        if name == "records.json":
            (WORK / name).write_bytes(data)
            assert portable(path.read_bytes()) == portable(data), "drift in " + name
        else:
            assert path.read_bytes() == data, "drift in " + name
        print(sha(data), name)


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--record"]):
        raise SystemExit("use python3 -B verify.py [--record], assertions required")
    print(HERE.name, "#3919", BASE, SHA)
    print(platform.system(), platform.machine(), platform.python_version(),
          "pyelftools", elftools.__version__, "Capstone", cs.__version__)
    for command in (["rustc", "+1.95.0", "-Vv"], ["cargo", "+1.95.0", "-V"], ["c++filt", "--version"]):
        print(subprocess.check_output(command, text=True).split("Copyright")[0].strip())
    WORK.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK) as staging:
        tmp = Path(staging)
        save(evaluate(tmp, *builds(tmp)), "--record" in sys.argv)
    print("PASS, replacement candidates only, zero new intervals")


if __name__ == "__main__":
    main()
