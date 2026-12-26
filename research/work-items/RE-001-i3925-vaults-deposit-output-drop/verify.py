#!/usr/bin/env python3
"""Rebuild and verify RE-001-i3925-vaults-deposit-output-drop (node 115, issue 3925).

core::ptr::drop_in_place::<DepositOutput> at 0x44e1250 (363 B), called only by Vault::new 0x44ae320
(RE-007-node115-vaults-identity-batch-2). The harness is the RE-001-i3925-vaults-vault-drop-glue workspace
with the batch-2 placeholder enum DepositOutput replaced by the layout recovered from the target drop arms.
Helpers (ELF reader, masked search, comparison with negative controls) come from the sibling packet
RE-001-i3925-vaults-vault-rmp-serialize/verify.py.

The body has one .rodata reference, the 24-entry jump table. Its object bytes are zero (each entry carries a
PC32 relocation to a label in the function), so it is checked entry by entry: target table entry i plus the
table address must equal START plus the rebuilt label offset of entry i.

Default: check committed bodies.bin/records.json against the target (no compiler needed).
--rebuild: rebuild harness/ (cargo +1.95.0, ThinLTO) and require the same body, relocations and jump table.
--write:   rebuild and rewrite bodies.bin and records.json.
"""
import argparse
import glob
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-001-i3925-vaults-deposit-output-drop"
SIBLING = ROOT / "research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py"
_spec = importlib.util.spec_from_file_location("i3925_vault_rmp_serialize_verify", SIBLING)
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)

START, SIZE = 0x44E1250, 363
DROP_SYM = "drop_in_place$LT$hl_i3925_b2_base..vault..DepositOutput$GT$"
CONTROLS = [(0x44AE320, 1253, "9new_vault"),
            (0x44E0B60, 367, "drop_in_place$LT$hl_i3925_b2_base..vault..Vault$GT$")]
SDALLOCX_GOT, JUMP_TABLE, TABLE_ENTRIES = 0x64DF4A0, 0x7D0004, 24
# Other masked occurrences of the same body (own FDE, own jump table). Observed, not claimed: their callers
# are outside vaults and the type they drop is not established.
OTHER_COPIES = [0x2C97170, 0x51C1890, 0x5631820, 0x5B1C630]


def parse(obj):
    shoff, = struct.unpack_from("<Q", obj, 40)
    entsize, count, shstrndx = struct.unpack_from("<HHH", obj, 58)
    sh = [struct.unpack_from("<IIQQQQIIQQ", obj, shoff + i * entsize) for i in range(count)]
    base = sh[shstrndx][4]
    names = [obj[base + s[0]:obj.index(bytes(1), base + s[0])].decode() for s in sh]
    symtab = next(i for i, s in enumerate(sh) if s[1] == 2)
    strbase = sh[sh[symtab][6]][4]
    syms = []
    for pos in range(sh[symtab][4], sh[symtab][4] + sh[symtab][5], 24):
        name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", obj, pos)
        syms.append((obj[strbase + name:obj.index(bytes(1), strbase + name)].decode(errors="replace"), shndx, value))
    rela = dict()
    for s in sh:
        if s[1] == 4:
            for pos in range(s[4], s[4] + s[5], 24):
                off, info, addend = struct.unpack_from("<QQq", obj, pos)
                rela.setdefault(s[7], []).append((off, info & 0xFFFFFFFF, info >> 32, addend))
    return sh, names, syms, rela


def jump_table_labels(obj, sym):
    """Return (reloc offset, rebuilt label offsets within the function) of the jump table the body uses."""
    sh, names, syms, rela = parse(obj)
    fsec = next(shndx for name, shndx, value in syms if name == sym)
    refs = [(off, si, addend) for off, kind, si, addend in rela[fsec] if names[syms[si][1]].startswith(".rodata")]
    assert len(refs) == 1, refs
    off, si, addend = refs[0]
    tsec, tbase = syms[si][1], syms[si][2] + addend + 4
    rows = sorted((o, k, s, a) for o, k, s, a in rela[tsec] if tbase <= o < tbase + 4 * TABLE_ENTRIES)
    assert len(rows) == TABLE_ENTRIES and all(k == 2 and syms[s][1] == fsec for o, k, s, a in rows), rows
    assert all(obj[sh[tsec][4] + o:sh[tsec][4] + o + 4] == bytes(4) for o, k, s, a in rows)
    return off, [syms[s][2] + a - (o - tbase) for o, k, s, a in rows]


def target_jump_table(data, start=START, table=JUMP_TABLE):
    raw = V.va_bytes(data, table, 4 * TABLE_ENTRIES)
    return [table + struct.unpack_from("<i", raw, 4 * i)[0] - start for i in range(TABLE_ENTRIES)]


def other_copies(data, body, relocs, labels):
    """Observation only: per other copy, FDE size, relocation destinations and jump-table label equality."""
    fde = dict((r["start"], r["end"]) for r in V.fde_extents(data)[1])
    rows = []
    for h in OTHER_COPIES:
        t = V.va_bytes(data, h, SIZE)
        ds = [h + r["offset"] + 4 + struct.unpack_from("<i", t, r["offset"])[0] for r in relocs]
        jt = [d for r, d in zip(relocs, ds) if r["rodata_bytes"] is not None][0]
        rows.append({"start": hex(h), "fde_size": fde.get(h, 0) - h if h in fde else None,
                     "allocator_destinations": sorted(set(hex(d) for d in ds if d != jt)),
                     "jump_table": hex(jt), "jump_table_labels_equal": target_jump_table(data, h, jt) == labels})
    return rows


def build():
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_BUILD_JOBS=os.environ.get("CARGO_BUILD_JOBS", "4"))
    funcs, table = dict(), None
    with tempfile.TemporaryDirectory(prefix="i3925-dout-") as tmp:
        env["CARGO_TARGET_DIR"] = tmp
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                        "--target", "x86_64-unknown-linux-gnu", "--manifest-path", str(HERE / "harness/Cargo.toml")],
                       cwd=str(ROOT), env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for p in sorted(glob.glob(tmp + "/x86_64-unknown-linux-gnu/release/deps/hl_i3925_b2_bin-*.rcgu.o.rcgu.o")):
            obj = Path(p).read_bytes()
            if obj[:4] != b"\x7fELF":
                continue
            try:
                rows = list(V.object_relocated_functions(obj))
            except AssertionError as e:
                print("  skipped object", Path(p).name.split(".")[-4][-12:], e.args[0][1:])
                continue
            for sym, body, relocs in rows:
                if DROP_SYM in sym and len(body) == SIZE and table is None:
                    table = jump_table_labels(obj, sym)
                funcs.setdefault(sym, (body, relocs))
    return funcs, table


def pick(funcs, part, size):
    hits = [(s, b, r) for s, (b, r) in funcs.items() if part in s and len(b) == size]
    assert len(hits) == 1, (part, size, [(s, len(b)) for s, (b, r) in funcs.items() if part in s])
    return hits[0]


def check_body(data, body, relocs, labels):
    """Relocation-masked body, every relocation destination, and the jump table entry by entry."""
    plain = [dict(r, rodata_bytes=None) for r in relocs]
    res, dests, rod, neg = V.check(data, START, body, plain)
    table_off = [r["offset"] for r in relocs if r["rodata_bytes"] is not None]
    assert len(table_off) == 1
    for r, d in zip(relocs, dests):
        if r["offset"] in table_off:
            assert d == JUMP_TABLE, hex(d)
        else:
            assert "_rjem_sdallocx" in r["symbol"] and d == SDALLOCX_GOT, (r["symbol"], hex(d))
    tgt = target_jump_table(data)
    assert tgt == labels, (tgt, labels)
    return res, dests, neg


def record(data, sym, body, relocs, labels):
    res, dests, neg = check_body(data, body, relocs, labels)
    return {"id": "node115-i3925-vaults-deposit-output-drop-%x" % START, "start": START, "end": START + SIZE,
            "start_va": hex(START), "size": SIZE, "symbol": sym, "body_offset": 0,
            "body_sha256": V.sha(body), "source_offset": 0, "source_body_sha256": V.sha(body),
            "target_body_sha256": V.sha(V.va_bytes(data, START, SIZE)), "relocations": relocs,
            "target_relocation_destinations": [hex(d) for d in dests],
            "jump_table": {"va": hex(JUMP_TABLE), "entries": TABLE_ENTRIES, "label_offsets": labels},
            "comparison": {k: v for k, v in res.items() if k != "raw_difference_offsets"},
            "negative_controls": neg,
            "masked_occurrences_in_text": [hex(h) for h in V.masked_hits(data, body, relocs)],
            "unclaimed_other_copies": other_copies(data, body, relocs, labels)}


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 -V', 'rustc 1.95.0 (59807616e 2026-04-14)', '[exit 0]', '$ cargo +1.95.0 -V', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', '[exit 0]', '$ sha256sum artifacts/node/115/hl-node', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '[exit 0]', '$ python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/verify.py --rebuild', '  skipped object rcgu (22,)', 'control 0x44ae320 1253 B _ZN14hl_i3925_b2_l19vault_new9new_vault17hbf393d13fc7542efE relocation_qualified True', 'control 0x44e0b60 367 B ce$LT$hl_i3925_b2_base..vault..Vault$GT$17h198b74707705704dE relocation_qualified True', 'rebuilt _ZN4core3ptr59drop_in_place$LT$hl_i3925_b2_base..vault..DepositOutput$GT$17ha38b7dd3764c5b00E 363 B, 9 relocations, jump table 24 entries', "0x44e1250 363 B {'raw_equal_bytes': 327, 'relocation_bytes': 36, 'raw_equal': False, 'relocation_qualified': True} relocs 9", "   negative controls {'bit_flips_rejected': 327, 'bit_flip_sites': 327, 'reloc_shifts_rejected': 9, 'truncation_rejected': 1}", "   relocation destinations ['0x64df4a0', '0x7d0004']", '   jump table 0x7d0004 24 entries equal; distinct label offsets [62, 84, 127, 228, 264, 353]', "masked occurrences in .text ['0x2c97170', '0x44e1250', '0x51c1890', '0x5631820', '0x5b1c630']", "   unclaimed copy {'start': '0x2c97170', 'fde_size': 363, 'allocator_destinations': ['0x64df4a0'], 'jump_table': '0x60b434', 'jump_table_labels_equal': True}", "   unclaimed copy {'start': '0x51c1890', 'fde_size': 363, 'allocator_destinations': ['0x64df4a0'], 'jump_table': '0x91d8dc', 'jump_table_labels_equal': True}", "   unclaimed copy {'start': '0x5631820', 'fde_size': 363, 'allocator_destinations': ['0x64df4a0'], 'jump_table': '0x9282d0', 'jump_table_labels_equal': True}", "   unclaimed copy {'start': '0x5b1c630', 'fde_size': 363, 'allocator_destinations': ['0x64df4a0'], 'jump_table': '0x93d6c0', 'jump_table_labels_equal': True}", 'rebuild reproduces committed body, relocations and jump table', 'VERIFIED research/work-items/RE-001-i3925-vaults-deposit-output-drop: 1 FDE relocation-qualified, 363 B, 0 non-relocation differences', '[exit 0]', '$ python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/verify.py', "0x44e1250 363 B {'raw_equal_bytes': 327, 'relocation_bytes': 36, 'raw_equal': False, 'relocation_qualified': True} relocs 9", "   negative controls {'bit_flips_rejected': 327, 'bit_flip_sites': 327, 'reloc_shifts_rejected': 9, 'truncation_rejected': 1}", "   relocation destinations ['0x64df4a0', '0x7d0004']", '   jump table 0x7d0004 24 entries equal; distinct label offsets [62, 84, 127, 228, 264, 353]', "masked occurrences in .text ['0x2c97170', '0x44e1250', '0x51c1890', '0x5631820', '0x5b1c630']", "   unclaimed copy {'start': '0x2c97170', 'fde_size': 363, 'allocator_destinations': ['0x64df4a0'], 'jump_table': '0x60b434', 'jump_table_labels_equal': True}", "   unclaimed copy {'start': '0x51c1890', 'fde_size': 363, 'allocator_destinations': ['0x64df4a0'], 'jump_table': '0x91d8dc', 'jump_table_labels_equal': True}", "   unclaimed copy {'start': '0x5631820', 'fde_size': 363, 'allocator_destinations': ['0x64df4a0'], 'jump_table': '0x9282d0', 'jump_table_labels_equal': True}", "   unclaimed copy {'start': '0x5b1c630', 'fde_size': 363, 'allocator_destinations': ['0x64df4a0'], 'jump_table': '0x93d6c0', 'jump_table_labels_equal': True}", 'VERIFIED research/work-items/RE-001-i3925-vaults-deposit-output-drop: 1 FDE relocation-qualified, 363 B, 0 non-relocation differences', '[exit 0]', '$ python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/control.py', '  skipped object rcgu (22,)', 'packet: V15(Option<u64>, String, String) -> DepositOutput drop glue (size B, relocation_qualified at 0x44e1250): [(363, True)]', '  skipped object rcgu (22,)', 'V15(u64, u64, String, String) -> DepositOutput drop glue (size B, relocation_qualified at 0x44e1250): [(327, False)]', '  skipped object rcgu (22,)', 'V15(String, String, Option<u64>) (declaration order only) -> DepositOutput drop glue (size B, relocation_qualified at 0x44e1250): [(363, True)]', '  skipped object rcgu (22,)', 'V15([u64; 2], String, String) -> DepositOutput drop glue (size B, relocation_qualified at 0x44e1250): [(327, False)]', '  skipped object rcgu (22,)', 'V15(Option<u32>, String, String) -> DepositOutput drop glue (size B, relocation_qualified at 0x44e1250): [(327, False)]', '  skipped object rcgu (22,)', 'batch-2 placeholder enum -> DepositOutput drop glue (size B, relocation_qualified at 0x44e1250): [(285, False)]', 'CONTROLS PASS: only a wide-niche 16-byte field beside the two Strings matches (any declaration order)', '[exit 0]', '$ python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/register.py', '1 unclaimed of 1 records: 0 added, 1 replaced', '[exit 0]', '$ python3 tools/vaults_registry_i3925.py --overlaps', 'node115 window overlaps: 0', '[exit 0]', '$ python3 research/work-items/RE-001-i3925-vaults-deposit-output-drop/callers.py 0x44e1250 0x2c97170 0x51c1890 0x5631820 0x5b1c630', "0x44e1250 sites 1 caller FDEs 1 ['0x44ae320'] caller components ['vaults']", "0x2c97170 sites 18 caller FDEs 11 ['0x2bfb080', '0x2c007e0', '0x2c00e90', '0x2c02dd0', '0x2c300a0', '0x2c36af0'] caller components ['unregistered']", "0x51c1890 sites 3 caller FDEs 3 ['0x51b6c20', '0x51c15a0', '0x51fb310'] caller components ['unregistered']", "0x5631820 sites 35 caller FDEs 22 ['0x54e1a00', '0x54e21b0', '0x54ece10', '0x54ed5f0', '0x54ee070', '0x54ee690'] caller components ['unregistered']", "0x5b1c630 sites 1 caller FDEs 1 ['0x5b1be90'] caller components ['unregistered']", '[exit 0]']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    data = V.load_target()
    built = None
    if args.rebuild or args.write:
        funcs, table = build()
        for cstart, csize, cpart in CONTROLS:
            csym, cbody, crel = pick(funcs, cpart, csize)
            cres = V.check(data, cstart, cbody, crel)[0]
            print("control", hex(cstart), csize, "B", csym[-60:], "relocation_qualified", cres["relocation_qualified"])
            assert cres["relocation_qualified"]
        sym, body, relocs = pick(funcs, DROP_SYM, SIZE)
        assert table is not None
        assert table[0] == [r["offset"] for r in relocs if r["rodata_bytes"] is not None][0]
        built = (sym, body, relocs, table[1])
        print("rebuilt", sym, len(body), "B,", len(relocs), "relocations, jump table", len(table[1]), "entries")
    if args.write:
        rec = record(data, *built)
        (HERE / "bodies.bin").write_bytes(built[1])
        (HERE / "records.json").write_text(json.dumps({"packet": REL, "target_sha256": V.TARGET_SHA256,
                                                       "records": [rec]}, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "bodies.bin").read_bytes()
    rec, = doc["records"]
    body = blob[rec["body_offset"]:rec["body_offset"] + rec["size"]]
    assert V.sha(body) == rec["body_sha256"] == rec["source_body_sha256"]
    if built:
        assert body == built[1] and rec["relocations"] == built[2], "rebuild differs from committed body"
        assert rec["jump_table"]["label_offsets"] == built[3], "rebuild jump table differs"
    assert record(data, rec["symbol"], body, rec["relocations"], rec["jump_table"]["label_offsets"]) == rec
    hits = rec["masked_occurrences_in_text"]
    assert hits == sorted(hex(h) for h in OTHER_COPIES + [START]), hits
    print(rec["start_va"], rec["size"], "B", dict((k, rec["comparison"][k]) for k in ("raw_equal_bytes",
          "relocation_bytes", "raw_equal", "relocation_qualified")), "relocs", len(rec["relocations"]))
    print("   negative controls", rec["negative_controls"])
    print("   relocation destinations", sorted(set(rec["target_relocation_destinations"])))
    print("   jump table", rec["jump_table"]["va"], rec["jump_table"]["entries"],
          "entries equal; distinct label offsets", sorted(set(rec["jump_table"]["label_offsets"])))
    print("masked occurrences in .text", hits)
    for row in rec["unclaimed_other_copies"]:
        print("   unclaimed copy", row)
    if built:
        print("rebuild reproduces committed body, relocations and jump table")
    print("VERIFIED", REL + ": 1 FDE relocation-qualified,", rec["size"], "B, 0 non-relocation differences")


if __name__ == "__main__":
    main()
