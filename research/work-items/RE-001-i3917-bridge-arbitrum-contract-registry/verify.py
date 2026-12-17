"""Rebuild the Arbitrum contract-address registry 0x154d390 of node #115 and compare it.

Builds probe/ and control/ (Rust 1.95.0, thin LTO, 16 codegen units, v0 mangling), takes the
contract_addresses body and its RELA fields, compares every non-relocation byte with the target FDE,
and checks the destination the target encodes in each field against a constraint that does not
come from the field itself. Never executes the node.
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, NREL = 0x154d390, 0x154e96a, 90
FUNC = ".text.contract_addresses"
UNWIND_RESUME_PLT = 0x63f0a50


def sha(b):
    return hashlib.sha256(b).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-s", "rust"], input="\n".join(names) + "\n", text=True,
                         capture_output=True, check=True).stdout.splitlines()
    return [re.sub(r"\[[0-9a-f]{16}\]", "", x) for x in out]


def stable(name):
    name = re.sub(r"\[[0-9a-f]{1,16}\]", "", name)
    name = re.sub(r"::h[0-9a-f]{16}$", "", name)
    name = re.sub(r"Cs[0-9A-Za-z]+_(\d)", r"Cs_\1", name)
    name = re.sub(r"\.Lanon\.[0-9a-f]+\.", ".Lanon.", name)
    return re.sub(r"anon\.[0-9a-f]+\.(\d+)\.llvm\.\d+", r"anon.\1.llvm", name)


def cstr(blob, off):
    return blob[off:blob.index(0, off)].decode()


def build(crate, out):
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--manifest-path",
           str(crate / "Cargo.toml"), "--target-dir", str(out), "--lib", "--", "-C", "save-temps",
           "-C", "symbol-mangling-version=v0"]
    subprocess.run(cmd, check=True, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    hits = []
    for obj in sorted((out / "release/deps").glob("arb_probe.arb_probe.*.rcgu.o")):
        data = obj.read_bytes()
        secs = sections(data)
        if any(s["name"] == FUNC for s in secs):
            hits.append((obj.name, data, secs))
    if len(hits) != 1:
        raise SystemExit("contract_addresses not unique: %d" % len(hits))
    name, data, secs = hits[0]
    tables = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in secs}
    syms = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))

    def rela(section):
        rows = []
        for off, info, add in struct.iter_unpack("<QQq", tables.get(".rela" + section, b"")):
            n, _, _, idx, value, _ = syms[info >> 32]
            rows.append(dict(offset=off, type=info & 0xffffffff, addend=add,
                             symbol=cstr(tables[".strtab"], n) if n else secs[idx]["name"],
                             section=secs[idx]["name"] if idx else None, value=value))
        return rows

    rows = rela(FUNC)
    for r, plain in zip(rows, demangle([r["symbol"] for r in rows])):
        r["plain"] = plain
    me = dict(object=name.split(".", 2)[2], body=tables[FUNC], rows=rows, tables=tables, rela=rela)
    wanted = {r["symbol"] for r in rows if r["section"] is None and r["symbol"].startswith("anon.")}
    for obj in sorted((out / "release/deps").glob("arb_probe.arb_probe.*.rcgu.o")):
        other = load(obj.read_bytes())
        for sym, (sec, value) in other["defined"].items():
            if sym in wanted:
                for r in rows:
                    if r["symbol"] == sym:
                        r.update(section=sec, value=value, home=other)
    return me


def load(data):
    secs = sections(data)
    tables = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in secs}
    syms = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
    defined = {}
    for n, info, _, idx, value, _ in syms:
        if n and 0 < idx < len(secs):
            defined[cstr(tables[".strtab"], n)] = (secs[idx]["name"], value)

    def rela(section):
        rows = []
        for off, info, add in struct.iter_unpack("<QQq", tables.get(".rela" + section, b"")):
            n, _, _, idx, value, _ = syms[info >> 32]
            rows.append(dict(offset=off, type=info & 0xffffffff, addend=add,
                             symbol=cstr(tables[".strtab"], n) if n else secs[idx]["name"],
                             section=secs[idx]["name"] if idx else None, value=value))
        return rows
    return dict(tables=tables, rela=rela, defined=defined)


def target_view(image):
    secs = {s["name"]: s for s in sections(image)}
    fdes = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}

    def va_bytes(va, n):
        for s in secs.values():
            if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"] and s["type"] != 8:
                return image[s["offset"] + va - s["address"]:s["offset"] + va - s["address"] + n]
        raise SystemExit("unmapped VA %x" % va)

    def section_of(va):
        for name, s in secs.items():
            if s["address"] and s["address"] <= va < s["address"] + s["size"]:
                return name
        return None

    def chunk(name):
        s = secs[name]
        return image[s["offset"]:s["offset"] + s["size"]]

    relative, imports = {}, {}
    dynsym, dynstr = chunk(".dynsym"), chunk(".dynstr")
    for va, info, add in struct.iter_unpack("<QQq", chunk(".rela.dyn")):
        if info == 8:
            relative[va] = add
        elif info & 0xffffffff == 6:
            imports[va] = cstr(dynstr, struct.unpack_from("<I", dynsym, (info >> 32) * 24)[0])
    return dict(secs=secs, fdes=fdes, va_bytes=va_bytes, section_of=section_of,
                relative=relative, imports=imports)


def location(view, va):
    raw = view["va_bytes"](va, 24)
    length, line, col = struct.unpack_from("<QII", raw, 8)
    return view["va_bytes"](view["relative"][va], length).decode(), line, col


def probe_object(out, section, offset, size):
    blob = out["tables"][section][offset:offset + size]
    fields = {r["offset"] - offset: r for r in out["rela"](section) if offset <= r["offset"] < offset + size}
    return blob, fields


def check_call(view, r, dest):
    if r["symbol"] == "_Unwind_Resume":
        assert dest == UNWIND_RESUME_PLT, r
        return "plt:_Unwind_Resume"
    assert dest in view["fdes"], ("call target is not an FDE start", r["plain"])
    return "fde-start"


def check_got(view, r, dest):
    assert view["section_of"](dest) == ".got", r
    if dest in view["imports"]:
        assert view["imports"][dest] == r["symbol"], (r, view["imports"][dest])
        return "got-import:" + r["symbol"]
    tgt = view["relative"][dest]
    if tgt in view["fdes"]:
        return "got-relative-fde:" + hex(tgt)
    assert view["section_of"](tgt) in (".data", ".bss") and not r["plain"].endswith("fmt"), r
    return "got-relative-data:" + hex(tgt)


def check_location(view, out, sec, blob, fields, dest):
    f = fields[0]
    poff = f["value"] + f["addend"]
    plen, pline, pcol = struct.unpack_from("<QII", blob, 8)
    pfile = out["tables"][f["section"]][poff:poff + plen].decode()
    tfile, tline, tcol = location(view, dest)
    if pfile.startswith("/rustc/"):
        assert (pfile, pline, pcol) == (tfile, tline, tcol), (pfile, tfile)
        return "location-equal:%s:%d:%d" % (tfile.rsplit("/", 1)[1], tline, tcol)
    assert pfile == "probe.rs" and tfile == "base/src/cid.rs", (pfile, tfile)
    return "location-cid:%d:%d" % (tline, tcol)


def check_data(view, out, r, dest):
    out = r.get("home", out)
    sec = r["section"] or ""
    base = r["value"] + r["addend"] + 4
    if sec.startswith(".text"):
        assert dest in view["fdes"] and base == 0, r
        return "fde-start-fnptr"
    if sec.startswith(".rodata"):
        lit = out["tables"][sec][base:]
        if ".str" in sec:
            lit = lit[:lit.index(0) + 1]
        assert lit and view["va_bytes"](dest, len(lit)) == lit, ("literal differs", r)
        return "rodata-literal-equal:%d" % len(lit)
    if sec.startswith(".data.rel.ro"):
        size = len(out["tables"][sec]) - base
        blob, fields = probe_object(out, sec, base, size)
        if size == 24 and 0 in fields and fields[0]["section"].startswith(".rodata"):
            return check_location(view, out, sec, blob, fields, dest)
        tgt = view["va_bytes"](dest, size)
        for off in range(0, size, 8):
            if off in fields:
                want = view["relative"].get(dest + off)
                assert want is not None and (want in view["fdes"] or view["section_of"](want) in (".data", ".bss")), (r, off)
            else:
                assert blob[off:off + 8] == tgt[off:off + 8], ("vtable word differs", r, off)
        return "vtable-shape-equal:%d" % size
    if sec.startswith(".data"):
        assert r["value"] == 0 and view["section_of"](dest) in (".data", ".bss"), r
        return "static-data:%s+0x%x" % (hex(dest), base)
    raise SystemExit("unclassified relocation %r" % (r,))


def check_field(view, out, r, dest):
    if r["type"] == 4:
        return check_call(view, r, dest)
    if r["type"] == 9:
        return check_got(view, r, dest)
    assert r["type"] == 2, r
    return check_data(view, out, r, dest)


def compare(view, target, key, out):
    body, rows = out["body"], out["rows"]
    mask = set()
    for r in rows:
        mask.update(range(r["offset"], r["offset"] + 4))
    n = max(len(body), len(target))
    diff = [i for i in range(n) if i >= len(body) or i >= len(target) or (i not in mask and body[i] != target[i])]
    rec = dict(object=re.sub(r"^[0-9a-f]{16}-", "", out["object"]), bytes=len(body), relocation_fields=len(rows), relocation_bytes=len(mask),
               non_relocation_differences=len(diff), first_difference=hex(START + diff[0]) if diff else None,
               unlinked_sha256=sha(body))
    if key == "control":
        assert diff, "negative control unexpectedly matched"
        return rec
    assert not diff and len(body) == len(target) and len(rows) == NREL, "probe mismatch"
    binding, seen = {}, {}
    for r in rows:
        assert r["addend"] in (-4, 20), r
        dest = START + r["offset"] + struct.unpack_from("<i", target, r["offset"])[0] - r["addend"]
        r["check"] = check_field(view, out, r, dest)
        ident = json.dumps(r["plain"] if r["type"] in (4, 9) else [r["symbol"], r["addend"]])
        if not r["check"].startswith("location-equal:"):
            assert binding.setdefault(ident, dest) == dest, ("symbol binds two destinations", ident)
        if r["type"] == 4:
            assert seen.setdefault(dest, ident) == ident, ("two callees share a destination", ident)
        r["destination"] = hex(dest)
    rec["distinct_call_targets"] = len(seen)
    rec["relocations"] = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"], symbol=stable(r["plain"]),
                               destination=r["destination"], check=r["check"]) for r in rows]
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == SHA, "wrong target"
    view = target_view(image)
    assert view["fdes"][START] == END, "FDE extent"
    t = view["secs"][".text"]
    target = image[t["offset"] + START - t["address"]:t["offset"] + END - t["address"]]
    report = dict(sha256=SHA, start=hex(START), end=hex(END),
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(), builds={})
    files = {}
    (ROOT / "work").mkdir(exist_ok=True)
    for key in ("probe", "control"):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            out = build(HERE / key, Path(tmp))
            report["builds"][key] = compare(view, target, key, out)
            if key == "probe":
                files["registry.o.bin"] = out["body"]
    files["records.json"] = (json.dumps(report, indent=1) + "\n").encode()
    for name, value in files.items():
        if args.write:
            (HERE / name).write_bytes(value)
        assert (HERE / name).read_bytes() == value, name + " drift"
    p, c = report["builds"]["probe"], report["builds"]["control"]
    print("probe: %d B, %d RELA fields (%d B), %d non-relocation differences, %d distinct call targets"
          % (p["bytes"], p["relocation_fields"], p["relocation_bytes"], p["non_relocation_differences"],
             p["distinct_call_targets"]))
    print("control: %d B, %d RELA fields, %d non-relocation differences, first at %s"
          % (c["bytes"], c["relocation_fields"], c["non_relocation_differences"], c["first_difference"]))
    for r in p["relocations"]:
        print("  +0x%04x t%d %s -> %s  %s" % (r["offset"], r["type"], r["destination"], r["check"], r["symbol"][:100]))


if __name__ == "__main__":
    main()
