"""RE-001 #3922 (fees owner). Check two node 115 pretty-JSON struct serializers against a Rust harness.

Default mode checks the committed bodies.bin and records.json against the target ELF.
--rebuild builds harness/ (rustc 1.95.0, locked crates, offline) once per codegen-unit count in targets.json and requires the same
bytes, relocation fields, symbols and LSDA call sites. --write regenerates the evidence.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
TARGETS = json.loads((HERE / "targets.json").read_text())


def check(cond, msg):
    if not cond:
        raise ValueError(msg)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def uleb(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, at


def call_sites(data):
    """Call-site rows (start, length, landing pad, action) of one LSDA."""
    check(data[0] == 255, "LSDA landing pad base")
    at = 1
    if data[at] != 255:
        _, at = uleb(data, at + 1)
    else:
        at += 1
    check(data[at] == 1, "LSDA call-site encoding")
    size, at = uleb(data, at + 1)
    end, rows = at + size, []
    while at < end:
        row = []
        for _ in range(4):
            value, at = uleb(data, at)
            row.append(value)
        rows.append(row)
    return rows


def build(target_dir, cgus):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), RUSTFLAGS="-C save-temps", CARGO_INCREMENTAL="0", CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(cgus))
    cmd = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "--target", TRIPLE]
    subprocess.run(cmd, cwd=HERE / "harness", env=env, check=True)
    return extract(Path(target_dir) / TRIPLE / "release" / "deps")


def extract(deps):
    """All functions of the post-LTO app objects: name -> [(code, fields, symbols, lsda rows)]."""
    from elftools.elf.elffile import ELFFile
    funcs = {}
    for path in sorted(deps.glob("app-*.rcgu.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            stem = path.name.split(".")[-3]
            for sec in elf.iter_sections():
                if not sec.name.startswith(".text.") or sec["sh_size"] == 0:
                    continue
                name = sec.name[6:]
                fields, names = [], []
                rela = elf.get_section_by_name(".rela" + sec.name)
                if rela is not None:
                    symtab = elf.get_section(rela["sh_link"])
                    for r in sorted(rela.iter_relocations(), key=lambda r: r["r_offset"]):
                        sym = symtab.get_symbol(r["r_info_sym"])
                        label = sym.name
                        if not label:
                            label = elf.get_section(sym["st_shndx"]).name
                        if sym["st_info"]["bind"] == "STB_LOCAL":
                            label = stem + ":" + label
                        fields.append(dict(offset=r["r_offset"], width=4, type=r["r_info_type"],
                                           addend=r["r_addend"]))
                        names.append(label)
                lsda = elf.get_section_by_name(".gcc_except_table." + name)
                rows = call_sites(lsda.data()) if lsda is not None else []
                funcs.setdefault(name, []).append((sec.data(), fields, names, rows))
    return funcs


def destination(body, start, field):
    return start + field["offset"] - field["addend"] + struct.unpack_from("<i", body, field["offset"])[0]


def target_reader():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == SHA, "target digest")
    secs = [s for s in sections(image) if s["address"]]

    def raw(va, length):
        s = next(s for s in secs if s["address"] <= va and va + length <= s["address"] + s["size"])
        i = va - s["address"] + s["offset"]
        return image[i:i + length]

    return raw, {f["start"]: f for f in eh_frame_records(image, secs)[1]}


def validate(blob, doc, target):
    raw, fdes = target
    check(doc["target_sha256"] == SHA and digest(blob) == doc["bodies_sha256"], "evidence digests")
    check(len(doc["records"]) == len(TARGETS), "record count")
    forward, reverse, total, equal, nfields = {}, {}, 0, 0, 0
    for rec, (start, end, cgus, label) in zip(doc["records"], TARGETS, strict=True):
        size = end - start
        check((rec["start"], rec["end"], rec["length"]) == (start, end, size), f"{start:x} extent")
        fde = fdes.get(start)
        check(fde is not None and fde["end"] == end, f"{start:x} FDE")
        code = blob[rec["source_offset"]:rec["source_offset"] + rec["length"]]
        body = raw(start, size)
        check(len(code) == size, f"{start:x} source length")
        check(digest(code) == rec["source_body_sha256"] and digest(body) == rec["target_body_sha256"],
              f"{start:x} body digests")
        fields = rec["relocations"]
        stats = compare(code, body, fields)
        check(stats["relocation_qualified"] and not stats["non_relocation_difference_offsets"],
              f"{start:x} differs outside relocation fields")
        check(not compare(code, body, [])["relocation_qualified"], f"{start:x} unmasked negative")
        for field in fields:
            check(field["type"] in (2, 4, 9, 41, 42) and code[field["offset"]:field["offset"] + 4] == bytes(4),
                  f"{start:x} field")
        check(len(rec["symbols"]) == len(fields), f"{start:x} symbol count")
        for field, symbol in zip(fields, rec["symbols"], strict=True):
            dest = destination(body, start, field)
            check(forward.setdefault((cgus, symbol), dest) == dest, f"{symbol} maps to two destinations")
            check(reverse.setdefault((cgus, dest), symbol) == symbol, f"{dest:x} maps to two symbols")
        target_rows = call_sites(raw(fde["lsda"], 4096)) if fde.get("lsda") else []
        check(rec["call_sites"] == target_rows, f"{start:x} LSDA call sites")
        total += size
        equal += stats["raw_equal_bytes"]
        nfields += len(fields)
    return dict(windows=len(TARGETS), bytes=total, raw_equal_bytes=equal, relocations=nfields,
                symbols=len(forward), destinations=len(reverse))


def negative_controls(blob, doc, target):
    rejected = []
    rec = doc["records"][0]
    for name in ("byte_flip_non_reloc", "truncated_body", "missing_relocation", "swapped_symbol", "lsda_row"):
        b, d = bytearray(blob), copy.deepcopy(doc)
        r = d["records"][0]
        if name == "byte_flip_non_reloc":
            masked = {f["offset"] + i for f in rec["relocations"] for i in range(4)}
            at = next(i for i in range(rec["length"]) if i not in masked)
            b[rec["source_offset"] + at] ^= 1
            r["source_body_sha256"] = digest(bytes(b[rec["source_offset"]:rec["source_offset"] + rec["length"]]))
        elif name == "truncated_body":
            r["length"] -= 1
        elif name == "missing_relocation":
            r["relocations"].pop(0)
            r["symbols"].pop(0)
        elif name == "swapped_symbol":
            r["symbols"][0] = next(s for s in r["symbols"] if s != r["symbols"][0])
        elif name == "lsda_row":
            r["call_sites"] = r["call_sites"][1:] if r["call_sites"] else [[0, 1, 0, 0]]
        d["bodies_sha256"] = digest(bytes(b))
        try:
            validate(bytes(b), d, target)
        except ValueError:
            rejected.append(name)
            continue
        raise AssertionError("control accepted: " + name)
    return rejected


def write(funcs, target):
    raw, _ = target
    records, blob, forward, reverse, used = [], b"", {}, {}, set()
    for start, end, cgus, label in TARGETS:
        body = raw(start, end - start)
        found = [(n, i, c) for n, cs in sorted(funcs[cgus].items()) for i, c in enumerate(cs)
                 if len(c[0]) == len(body) and compare(c[0], body, c[1])["relocation_qualified"]
                 and all(forward.get((cgus, s), d) == d and reverse.get((cgus, d), s) == s
                         for s, d in zip(c[2], (destination(body, start, f) for f in c[1])))
                 and (n, i) not in used]
        check(found, f"{start:x} has no qualifying rebuilt function")
        name, idx, (code, fields, names, rows) = found[0]
        used.add((name, idx))
        for f, s in zip(fields, names):
            forward[(cgus, s)], reverse[(cgus, destination(body, start, f))] = destination(body, start, f), s
        stats = compare(code, body, fields)
        records.append(dict(label=label, start=start, end=end, codegen_units=cgus, length=len(code), source_offset=len(blob),
                            symbol=name, source_body_sha256=digest(code), target_body_sha256=digest(body),
                            raw_equal_bytes=stats["raw_equal_bytes"],
                            raw_difference_offsets=stats["raw_difference_offsets"],
                            relocations=fields, symbols=names, call_sites=rows))
        blob += code
    doc = dict(packet=HERE.name, component="fees", issue=3922, target="node115", target_sha256=SHA,
               compiler="rustc 1.95.0, opt-level 3, ThinLTO, overflow checks, codegen units per record, save-temps",
               bodies_sha256=digest(blob), records=records)
    return blob, doc


def pick(funcs, rec):
    for code, fields, names, rows in funcs.get(rec["symbol"], []):
        if len(code) == rec["length"]:
            return code, fields, names, rows
    raise ValueError("rebuilt objects lack " + rec["symbol"])


EXPECTED_OFFLINE_EXACT = ['$ rustc +1.95.0 -V', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ python3 -B research/work-items/RE-001-i3922-fees-referral-pretty-ser/verify.py --rebuild --self-test --target-dir $TMPDIR/pk2', '    Finished `release` profile [optimized] target(s) in 30.55s', '    Finished `release` profile [optimized] target(s) in 26.38s', 'PASS (REBUILD): rebuilt objects equal committed bodies, fields, symbols and LSDA rows', 'PASS: 2/2 windows relocation-qualified, 1165 B, 1033 B raw-equal, 33 relocation fields, 27 symbols to 27 destinations one-to-one, LSDA call sites equal, 0 non-reloc diffs', 'PASS (SELF-TEST): 5/5 negative controls rejected: byte_flip_non_reloc, truncated_body, missing_relocation, swapped_symbol, lsda_row', '', '$ negative results: each target against the other build (tools: capstone mnemonic ratio, length)', 'codegen-units=2', '0x2745bb0 607', '    1.000 607 SAMELEN nonreloc_diffs=0 raw=543 <app::Required as serde_core::ser::Serialize>::serialize 17h1bb0581315abf6f7E', '0x2745e10 558', '    0.815 698  <app::Referrals as serde_core::ser::Serialize>::serialize 17hc06ef7b7ddd5aa3fE', 'codegen-units=3', '0x2745bb0 607', '    0.596 524  <app::Required as serde_core::ser::Serialize>::serialize 17h632b52db487f8083E', '0x2745e10 558', '    1.000 558 SAMELEN nonreloc_diffs=0 raw=490 <app::Referrals as serde_core::ser::Serialize>::serialize 17h23e592f7a85b3a0bE', '', '$ callers in #115 (direct e8/e9 scan of .text)', '0x24a5b60 10 25dd715(25dd560) 25dd77e(25dd560) 260cabe(260ca70) 2739614(2739570) 273967a(2739570) 27396e0(2739570) 273b2aa(273b200) 273b313(273b200) 273b37f(273b200) 2745c56(2745bb0)', '0x259f500 1 2745ecf(2745e10)', '0x2745bb0 1 273ad7c(273ab80)', '0x2745e10 1 273aeca(273ab80)', '', '$ call targets of 0x259f500 (referralStates entry) in #115', ' 259f514:\tcall   26077c0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3740c70>', ' 259f680:\tcall   231e050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3a2a3e0>', ' 259f69f:\tcall   2739570 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x360eec0>', ' 259f6db:\tcall   231e050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3a2a3e0>', ' 259f6ff:\tcall   231e050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3a2a3e0>', ' 259f7c0:\tcall   231e050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3a2a3e0>', ' 259f81a:\tcall   231e050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3a2a3e0>', ' 259f851:\tcall   231e050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3a2a3e0>', ' 259f872:\tcall   231e050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3a2a3e0>', ' 259f896:\tcall   231e050 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3a2a3e0>', '', '$ owners.tsv rows (RE-001-node115-function-owners)', '0x2739570\t0x2739834\t708\t1\tlead\tcomponent:fees\tregistered-claim\tcomponent of the window; its label names no type or path that agrees\tfees\tfees', '0x273ab80\t0x273b1f6\t1654\t0\tlead\tcomponent:fees\tinventory\tonly this inventory lists it\t\tfees', '0x2745bb0\t0x2745e0f\t607\t0\tlead\tcrate:serde_json\tlibrary-location\tLocations of crate:serde_json\t\t', '0x2745e10\t0x274603e\t558\t0\tlead\tcrate:serde_json\tlibrary-location\tLocations of crate:serde_json\t\t', '', '$ field-name strings in #115', "0x4592a8 8 b'required'", "0x459e80 4 b'code'", "0x5f69c1 10 b'nReferrals'", "0x5f69cb 14 b'referralStates'"]

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

EXPECTED_TARGETS_EXACT = [[41180080, 41180687, 2, 'fees pretty JSON serializer of a struct with one field required: Amount'], [41180688, 41181246, 3, 'fees pretty JSON serializer of a struct with fields code, nReferrals, referralStates']]

def targets_exact_mismatch(value):
    return None if value == EXPECTED_TARGETS_EXACT else 'targets.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')
    if targets_exact_mismatch(__import__('json').loads((_packet / 'targets.json').read_text())):
        raise SystemExit('targets.json exact mismatch')

def main():
    _exact_packet_check()
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--target-dir")
    args = ap.parse_args()
    target = target_reader()
    funcs = None
    if args.rebuild or args.write:
        with tempfile.TemporaryDirectory() as td:
            funcs = {c: build(Path(args.target_dir or td) / ("cgu" + str(c)), c) for c in sorted(set(t[2] for t in TARGETS))}
    if args.write:
        blob, doc = write(funcs, target)
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        print(f"WROTE {len(doc['records'])} records, {len(blob)} B")
    blob = (HERE / "bodies.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_text())
    if args.rebuild:
        for rec in doc["records"]:
            got = pick(funcs[rec["codegen_units"]], rec)
            src = blob[rec["source_offset"]:rec["source_offset"] + rec["length"]]
            want = (src, rec["relocations"], rec["symbols"], rec["call_sites"])
            check(got == want, f"rebuilt {rec['start']:x} differs from committed evidence")
        print("PASS (REBUILD): rebuilt objects equal committed bodies, fields, symbols and LSDA rows")
    s = validate(blob, doc, target)
    print(f"PASS: {s['windows']}/{s['windows']} windows relocation-qualified, {s['bytes']} B, "
          f"{s['raw_equal_bytes']} B raw-equal, {s['relocations']} relocation fields, "
          f"{s['symbols']} symbols to {s['destinations']} destinations one-to-one, "
          "LSDA call sites equal, 0 non-reloc diffs")
    if args.self_test:
        ctrls = negative_controls(blob, doc, target)
        print(f"PASS (SELF-TEST): {len(ctrls)}/5 negative controls rejected: {', '.join(ctrls)}")


if __name__ == "__main__":
    main()
