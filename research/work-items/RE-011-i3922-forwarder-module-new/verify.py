"""RE-011 3922 (evm-rpc). Check node 115 RpcModule::new for the Forwarder context (0x16b4720) against a Rust build.

Default mode checks the committed bodies.bin and records.json against the target ELF.
--rebuild builds harness/ (rustc 1.95.0, locked crates, ThinLTO, codegen-units 9 for evmrpc and 16 elsewhere,
hyper 0.14.16 patched with the RE-002-i3929-p01-hyper-fork-client fork patch) and requires the same bytes,
relocation fields, symbols and LSDA call sites. --write regenerates the evidence. --scan compares every rebuilt
function with same-length unregistered node 115 FDEs.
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


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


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


HARNESS = HERE / "harness"
PATCH = ROOT / "research/work-items/RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch"


def hyper_source(ws):
    """hyper 0.14.16 from the cargo cache, patched into the private fork as in RE-002-i3929-p01-hyper-fork-client."""
    import glob
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    crates = sorted(glob.glob(str(home / "registry/cache/*/hyper-0.14.16.crate")))
    check(crates, "hyper-0.14.16.crate missing from the cargo cache (run cargo fetch in harness/)")
    subprocess.run(["tar", "xzf", crates[0], "-C", str(ws), "--exclude", "*/Cargo.toml.orig",
                    "--exclude", "*/.cargo_vcs_info.json"], check=True)
    (ws / "hyper-0.14.16").rename(ws / "hyper-fork")
    with PATCH.open("rb") as patch:
        subprocess.run(["patch", "-p1", "-s", "-d", str(ws / "hyper-fork")], stdin=patch, check=True)


def build(target_dir, cgus):
    import shutil
    check(cgus == 9, "the harness fixes codegen-units = 9 for evmrpc (16 elsewhere) in its Cargo.toml")
    target_dir = Path(target_dir)
    ws = target_dir / "ws"
    check(not ws.exists(), "use a fresh --target-dir")
    shutil.copytree(HARNESS, ws)
    hyper_source(ws)
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps")
    subprocess.run(["cargo", "+1.95.0", "fetch", "--locked"], cwd=ws, env=env, check=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
                   cwd=ws, env=env, check=True)
    return extract(target_dir / TRIPLE / "release" / "deps")


def extract(deps):
    """All functions of the post-LTO objects of the fwdp link: name -> [(code, fields, symbols, lsda rows)]."""
    from elftools.elf.elffile import ELFFile
    funcs = {}
    for path in sorted(deps.glob("fwdp-*.rcgu.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            stem = path.name.split(".", 1)[1]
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
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target="node115", target_sha256=SHA,
               compiler="rustc 1.95.0, opt-level 3, ThinLTO, overflow checks, codegen units per record, save-temps",
               bodies_sha256=digest(blob), records=records)
    return blob, doc


def pick(funcs, rec):
    for code, fields, names, rows in funcs.get(rec["symbol"], []):
        if len(code) == rec["length"]:
            return code, fields, names, rows
    raise ValueError("rebuilt objects lack " + rec["symbol"])


def scan(funcs, target):
    """Every rebuilt function against same-length node 115 FDEs (relocation-masked) that the registry does not hold yet."""
    import collections
    import glob
    raw, fdes = target
    registered = set()
    for path in glob.glob(str(ROOT / "research/byte-windows/*.json")):
        registered.update(w["start"] for w in json.loads(Path(path).read_text())["windows"])
    by_length = collections.defaultdict(list)
    for start, fde in fdes.items():
        by_length[fde["end"] - start].append(start)
    for name, copies in sorted(funcs.items()):
        for code, fields, _names, _rows in copies:
            if len(code) < 16:
                continue
            try:
                hits = [s for s in by_length.get(len(code), []) if compare(code, raw(s, len(code)), fields)["relocation_qualified"]]
            except ValueError:
                continue
            new = [hex(s) for s in hits if s not in registered]
            if new:
                print(f"SCAN {len(code)} B, {len(hits)} equal FDEs, unregistered {new[:6]} {name[:110]}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--scan", action="store_true")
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
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_222_0134)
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
    if args.scan:
        scan(funcs[9], target)
    if args.self_test:
        ctrls = negative_controls(blob, doc, target)
        print(f"PASS (SELF-TEST): {len(ctrls)}/5 negative controls rejected: {', '.join(ctrls)}")


if __name__ == "__main__":
    main()
