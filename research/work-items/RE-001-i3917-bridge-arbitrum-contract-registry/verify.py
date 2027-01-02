"""Rebuild the Arbitrum contract-address registry 0x154d390 of node #115 and compare it.

Builds probe/ and control/ (Rust 1.95.0, thin LTO, 16 codegen units, v0 mangling), takes the
contract_addresses body and its RELA fields, compares every non-relocation byte with the target FDE,
and checks the destination the target encodes in each field against a constraint that does not
come from the field itself. Never executes the node.
"""
import argparse
import hashlib
import os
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
FUNCS = dict(
    contract_addresses=(0x154d390, 0x154e96a, 90, None),
    outer_fold=(0x155c8d0, 0x155ca52, 6, ("Map<alloc::collections::btree::map::IntoIter<ext::EvmChain", ">::fold")),
    evm_chain_display=(0x1603620, 0x160371d, 23, ("^<ext::EvmChain as core::fmt::Display>::fmt",)),
    inner_fold=(0x155cd10, 0x155cec7, 12, ("Map<alloc::collections::btree::map::IntoIter<&str, &str>", ">::fold")),
)
LTO_FUNCS = dict(
    outer_collect=(0x1533700, 0x15339f8, 20, ("^<alloc::collections::btree::map::BTreeMap<ext::EvmChain, ", " as core::iter::traits::collect::FromIterator", ">::from_iter")),
    from_iter=(0x1533a00, 0x1533d31, 17, ("^<alloc::collections::btree::map::BTreeMap<arb_probe::Cid, arb_probe::H160> as core::iter::traits::collect::FromIterator", ">::from_iter")),
)
START, END, NREL = FUNCS["contract_addresses"][:3]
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


def remap_std():
    """Keep std paths at /rustc/COMMIT/ (as in 115) when the toolchain has rust-src installed."""
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    info = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    commit = next(line.split()[1] for line in info.splitlines() if line.startswith("commit-hash:"))
    return "--remap-path-prefix=%s/lib/rustlib/src/rust=/rustc/%s" % (sysroot, commit)


def build(crate, out):
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--manifest-path",
           str(crate / "Cargo.toml"), "--target-dir", str(out), "--lib", "--", "-C", "save-temps",
           "-C", "symbol-mangling-version=v0", remap_std()]
    subprocess.run(cmd, check=True, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    objs = []
    found = sorted((out / "release/deps").glob("arb_probe.arb_probe.*.rcgu.o"))
    found += sorted((out / "release/deps").glob("arb_probe.ext-*.ext.*.rcgu.o.rcgu.o"))
    for obj in found:
        if obj.name.startswith("arb_probe.arb_probe.") and obj.name.endswith(".o.rcgu.o"):
            continue
        o = load(obj.read_bytes())
        o["name"] = obj.name.split(".", 2)[2]
        objs.append(o)
    return objs


def build_lto(crate, out):
    env = dict(os.environ, RUSTFLAGS="-C symbol-mangling-version=v0")
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--manifest-path",
           str(crate / "Cargo.toml"), "--target-dir", str(out), "--bin", "arbmain", "--", "-C", "save-temps", remap_std()]
    subprocess.run(cmd, check=True, cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    objs = []
    for obj in sorted((out / "release/deps").glob("arbmain-*.arb_probe-*.arb_probe.*.rcgu.o.rcgu.o")):
        o = load(obj.read_bytes())
        o["name"] = "lto." + obj.name.split(".", 3)[3]
        objs.append(o)
    return objs


def find_function(objs, pattern):
    hits = []
    for o in objs:
        texts = [n for n in o["tables"] if n.startswith(".text.")]
        if pattern is None:
            hits += [(o, n) for n in texts if n == FUNC]
            continue
        for n, plain in zip(texts, demangle([n[6:] for n in texts])):
            plain = stable(plain)
            if all(plain.startswith(p[1:]) if p.startswith("^") else p in plain for p in pattern):
                hits.append((o, n))
    if len(hits) != 1:
        raise SystemExit("function %r not unique: %d" % (pattern, len(hits)))
    o, sec = hits[0]
    rows = o["rela"](sec)
    for r, plain in zip(rows, demangle([r["symbol"] for r in rows])):
        r["plain"] = plain
    wanted = set(r["symbol"] for r in rows if r["section"] is None and r["symbol"].startswith("anon."))
    for other in objs:
        for sym, (s, value) in other["defined"].items():
            if sym in wanted:
                for r in rows:
                    if r["symbol"] == sym:
                        r.update(section=s, value=value, home=other)
    return dict(object=o["name"], body=o["tables"][sec], rows=rows, tables=o["tables"], rela=o["rela"], section=sec)


def load(data):
    secs = sections(data)
    tables = dict((s["name"], data[s["offset"]:s["offset"] + s["size"]]) for s in secs)
    syms = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
    defined = dict()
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
        if not (dest == UNWIND_RESUME_PLT):
            raise AssertionError(r)
        return "plt:_Unwind_Resume"
    if not (dest in view["fdes"]):
        raise AssertionError(("call target is not an FDE start", r["plain"]))
    return "fde-start"


def check_got(view, r, dest):
    if not (view["section_of"](dest) == ".got"):
        raise AssertionError(r)
    if dest in view["imports"]:
        if not (view["imports"][dest] == r["symbol"]):
            raise AssertionError((r, view["imports"][dest]))
        return "got-import:" + r["symbol"]
    tgt = view["relative"][dest]
    if tgt in view["fdes"]:
        return "got-relative-fde:" + hex(tgt)
    if not (view["section_of"](tgt) in (".data", ".bss") and not r["plain"].endswith("fmt")):
        raise AssertionError(r)
    return "got-relative-data:" + hex(tgt)


def check_location(view, out, sec, blob, fields, dest):
    f = fields[0]
    poff = f["value"] + f["addend"]
    plen, pline, pcol = struct.unpack_from("<QII", blob, 8)
    pfile = out["tables"][f["section"]][poff:poff + plen].decode()
    tfile, tline, tcol = location(view, dest)
    if pfile.startswith("/rustc/"):
        if not ((pfile, pline, pcol) == (tfile, tline, tcol)):
            raise AssertionError((pfile, tfile))
        return "location-equal:%s:%d:%d" % (tfile.rsplit("/", 1)[1], tline, tcol)
    if not (pfile == "probe.rs" and tfile == "base/src/cid.rs"):
        raise AssertionError((pfile, tfile))
    return "location-cid:%d:%d" % (tline, tcol)


def check_data(view, out, r, dest):
    out = r.get("home", out)
    sec = r["section"] or ""
    base = r["value"] + r["addend"] + 4
    if sec.startswith(".text"):
        if not (dest in view["fdes"] and base == 0):
            raise AssertionError(r)
        return "fde-start-fnptr"
    if sec.startswith(".rodata") and out is r.get("home", out) and base == 0 and out["rela"](sec) and all(
            e["section"] == out["section"] for e in out["rela"](sec)):
        return check_jump_table(view, out, sec, r, dest)
    if sec.startswith(".rodata"):
        lit = out["tables"][sec][base:]
        cst = re.fullmatch(r"\.rodata\.cst(\d+)", sec)
        if cst:
            lit = lit[:int(cst.group(1))]
        if ".str" in sec:
            lit = lit[:lit.index(0) + 1]
        if not (lit and view["va_bytes"](dest, len(lit)) == lit):
            raise AssertionError(("literal differs", r))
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
                if not (want is not None and (want in view["fdes"] or view["section_of"](want) in (".data", ".bss"))):
                    raise AssertionError((r, off))
            else:
                if not (blob[off:off + 8] == tgt[off:off + 8]):
                    raise AssertionError(("vtable word differs", r, off))
        return "vtable-shape-equal:%d" % size
    if sec.startswith(".data"):
        if not (r["value"] == 0 and view["section_of"](dest) in (".data", ".bss")):
            raise AssertionError(r)
        return "static-data:%s+0x%x" % (hex(dest), base)
    raise SystemExit("unclassified relocation %r" % (r,))


def check_jump_table(view, out, sec, r, dest):
    # Each probe entry is a PC32 relocation (label - entry) into the function own text, so the
    # label offset is addend - 4k. The target entry k holds label - table as a signed 32-bit value.
    entries = sorted(out["rela"](sec), key=lambda e: e["offset"])
    if not ([e["offset"] for e in entries] == [4 * k for k in range(len(entries))]):
        raise AssertionError(r)
    if not (len(out["tables"][sec]) == 4 * len(entries)):
        raise AssertionError(r)
    tgt = view["va_bytes"](dest, 4 * len(entries))
    for k, e in enumerate(entries):
        if not (e["type"] == 2):
            raise AssertionError(e)
        label = e["value"] + e["addend"] - 4 * k
        if not (dest + struct.unpack_from("<i", tgt, 4 * k)[0] - r["fn_start"] == label):
            raise AssertionError(("jump table entry", k))
    return "jump-table-equal:%d" % len(entries)


def check_field(view, out, r, dest):
    if r["type"] == 4:
        return check_call(view, r, dest)
    if r["type"] == 9:
        return check_got(view, r, dest)
    if not (r["type"] == 2):
        raise AssertionError(r)
    return check_data(view, out, r, dest)


def compare(view, image, key, out, start, end, nrel):
    t = view["secs"][".text"]
    target = image[t["offset"] + start - t["address"]:t["offset"] + end - t["address"]]
    body, rows = out["body"], out["rows"]
    mask = set()
    for r in rows:
        mask.update(range(r["offset"], r["offset"] + 4))
    n = max(len(body), len(target))
    diff = [i for i in range(n) if i >= len(body) or i >= len(target) or (i not in mask and body[i] != target[i])]
    rec = dict(start=hex(start), end=hex(end), object=re.sub(r"[0-9a-f]{1,16}-(?=cgu\.)", "", out["object"]), bytes=len(body),
               relocation_fields=len(rows), relocation_bytes=len(mask), non_relocation_differences=len(diff),
               first_difference=hex(start + diff[0]) if diff else None, unlinked_sha256=sha(body))
    if key == "control":
        if not (diff):
            raise AssertionError("negative control unexpectedly matched")
        return rec
    if not (not diff and len(body) == len(target) and len(rows) == nrel):
        raise AssertionError(("probe mismatch", hex(start), len(diff)))
    binding, seen = dict(), dict()
    for r in rows:
        if not (r["addend"] in (-4, 20)):
            raise AssertionError(r)
        dest = start + r["offset"] + struct.unpack_from("<i", target, r["offset"])[0] - r["addend"]
        r["fn_start"] = start
        r["check"] = check_field(view, out, r, dest)
        ident = json.dumps(r["plain"] if r["type"] in (4, 9) else [r["symbol"], r["addend"]])
        if not r["check"].startswith("location-equal:"):
            if not (binding.setdefault(ident, dest) == dest):
                raise AssertionError(("symbol binds two destinations", ident))
        if r["type"] == 4:
            if not (seen.setdefault(dest, ident) == ident):
                raise AssertionError(("two callees share a destination", ident))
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
    if not (sha(image) == SHA):
        raise AssertionError("wrong target")
    view = target_view(image)
    for name, (start, end, _n, _p) in list(FUNCS.items()) + list(LTO_FUNCS.items()):
        if not (view["fdes"][start] == end):
            raise AssertionError(("FDE extent", name))
    report = dict(sha256=SHA, rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  probe=dict(), control=dict())
    files = dict()
    (ROOT / "work").mkdir(exist_ok=True)
    for key in ("probe", "control"):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            objs = build(HERE / key, Path(tmp))
            names = FUNCS if key == "probe" else ["contract_addresses"]
            for name in names:
                start, end, nrel, pattern = FUNCS[name]
                out = find_function(objs, pattern)
                report[key][name] = compare(view, image, key, out, start, end, nrel)
                if key == "probe":
                    files[name + ".o.bin"] = out["body"]
            if key == "probe":
                for name, (start, end, nrel, pattern) in LTO_FUNCS.items():
                    out = find_function(objs, pattern)
                    report["control"][name] = compare(view, image, "control", out, start, end, nrel)
    report["lto"] = dict()
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        objs = build_lto(HERE / "lto", Path(tmp))
        for name, (start, end, nrel, pattern) in LTO_FUNCS.items():
            out = find_function(objs, pattern)
            report["lto"][name] = compare(view, image, "lto", out, start, end, nrel)
            files[name + ".o.bin"] = out["body"]
    files["records.json"] = (json.dumps(report, indent=1) + "\n").encode()
    for name, value in files.items():
        if args.write:
            (HERE / name).write_bytes(value)
        if not ((HERE / name).read_bytes() == value):
            raise AssertionError(name + " drift")
    for key, name, p in [("probe", n, x) for n, x in report["probe"].items()] + [("lto", n, x) for n, x in report["lto"].items()]:
        print(key + " %s %s..%s: %d B, %d RELA fields (%d B), %d non-relocation differences, %d distinct call targets"
              % (name, p["start"], p["end"], p["bytes"], p["relocation_fields"], p["relocation_bytes"],
                 p["non_relocation_differences"], p["distinct_call_targets"]))
    for name, c in report["control"].items():
        print("control %s: %d B, %d RELA fields, %d non-relocation differences, first at %s"
              % (name, c["bytes"], c["relocation_fields"], c["non_relocation_differences"], c["first_difference"]))
    for name, p in list(report["probe"].items()) + list(report["lto"].items()):
        for r in p["relocations"]:
            print("  %s +0x%04x t%d %s -> %s  %s" % (name, r["offset"], r["type"], r["destination"], r["check"], r["symbol"][:100]))


if __name__ == "__main__":
    main()
