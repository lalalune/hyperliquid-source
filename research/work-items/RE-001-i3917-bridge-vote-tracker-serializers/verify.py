"""Rebuild the Bridge2 vote-tracker MessagePack serializers of node #115 and compare them.

Stages probe/ with the repository-vendored crates (rmp 0.8.15 writers kept out of line, as the
target calls them), builds it as an rlib linked into a bin with thin LTO (Rust 1.95.0, v0 mangling),
takes the four VoteTrackerInner serialize bodies from the post-LTO objects, compares every
non-relocation byte with the target FDEs and checks each RELA field destination. Two negative
controls: no identity adapter on the L1Map iterator, and rmp writers left to the inliner.
Never executes the node.
"""
import argparse
import hashlib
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
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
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
    rec = dict(start=hex(start), end=hex(end), object=re.sub(r"^[0-9a-f]{16}-", "", out["object"]), bytes=len(body),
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


FUNCS = dict(
    withdrawal_row104_a=(0x3683980, 0x3683bc9, ("^<vt_probe::bridge::VoteTrackerInner<vt_probe::bridge::NoopHardQuorumPolicy, [u8; 32: usize], vt_probe::WithdrawalVote, [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize",), 11),
    withdrawal_row104_b=(0x3683bd0, 0x3683e19, ("^<vt_probe::bridge::VoteTrackerInner<vt_probe::bridge::NoopHardQuorumPolicy, [u8; 32: usize], primitive_types::H256, [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize",), 11),
    validator_set_row48_a=(0x36842c0, 0x3684518, ("^<vt_probe::bridge::VoteTrackerInner<vt_probe::bridge::NoopHardQuorumPolicy, u64, (), [u8; 32: usize], [u8; 20: usize], vt_probe::bridge::Sig> as serde_core::ser::Serialize>::serialize",), 11),
    validator_set_row48_b=(0x3685e30, 0x3686088, ("^<vt_probe::bridge::VoteTrackerInner<vt_probe::bridge::NoopHardQuorumPolicy, u64, (), [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize",), 11),
    validator_set_votes_sig=(0x36811f0, 0x3681466, ("^<vt_probe::bridge::UniqueKeyState<(), [u8; 32: usize], [u8; 20: usize], vt_probe::bridge::Sig> as serde_core::ser::Serialize>::serialize", "Serializer<&mut alloc::vec::Vec<u8>>"), None),
    validator_set_votes_unit=(0x367ee80, 0x367f0f6, ("^<vt_probe::bridge::UniqueKeyState<(), [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize", "Serializer<&mut alloc::vec::Vec<u8>>"), None),
    withdrawal_votes_h256=(0x367e750, 0x367e9e8, ("^<vt_probe::bridge::UniqueKeyState<primitive_types::H256, [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize", "Serializer<&mut alloc::vec::Vec<u8>>"), None),
    withdrawal_votes_struct=(0x3680740, 0x3680a06, ("^<vt_probe::bridge::UniqueKeyState<vt_probe::WithdrawalVote, [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize", "Serializer<&mut alloc::vec::Vec<u8>>"), None),
    withdrawal_vote=(0x44d6240, 0x44d6372, ("^<vt_probe::WithdrawalVote as serde_core::ser::Serialize>::serialize", "Serializer<&mut alloc::vec::Vec<u8>>"), None),
    buffered_votes_struct=(0x3681900, 0x3681cf6, ("^<vt_probe::bridge::UniqueKeyState<vt_probe::WithdrawalVote, [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize", "Serializer<alloc::vec::Vec<u8>>"), None),
    buffered_votes_h256=(0x367fc60, 0x3680086, ("^<vt_probe::bridge::UniqueKeyState<primitive_types::H256, [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize", "Serializer<alloc::vec::Vec<u8>>"), None),
    buffered_votes_sig=(0x367f3a0, 0x367f82a, ("^<vt_probe::bridge::UniqueKeyState<(), [u8; 32: usize], [u8; 20: usize], vt_probe::bridge::Sig> as serde_core::ser::Serialize>::serialize", "Serializer<alloc::vec::Vec<u8>>"), None),
    buffered_votes_unit=(0x367d400, 0x367d88a, ("^<vt_probe::bridge::UniqueKeyState<(), [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize", "Serializer<alloc::vec::Vec<u8>>"), None),
    deposit_row136=(0x3685970, 0x3685bf5, ("^<vt_probe::bridge::VoteTrackerInner<vt_probe::HardQuorumPolicy, ([u8; 32: usize], [u8; 32: usize]), vt_probe::DepositVote, [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize",), 11),
    deposit_votes_struct=(0x3682ea0, 0x3683166, ("^<vt_probe::bridge::UniqueKeyState<vt_probe::DepositVote, [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize", "Serializer<&mut alloc::vec::Vec<u8>>"), None),
    deposit_vote=(0x44d39a0, 0x44d3ad2, ("^<vt_probe::DepositVote as serde_core::ser::Serialize>::serialize", "Serializer<&mut alloc::vec::Vec<u8>>"), None),
    buffered_deposit_votes_struct=(0x3680340, 0x3680736, ("^<vt_probe::bridge::UniqueKeyState<vt_probe::DepositVote, [u8; 32: usize], [u8; 20: usize], ()> as serde_core::ser::Serialize>::serialize", "Serializer<alloc::vec::Vec<u8>>"), None),
    buffered_deposit_vote=(0x44d3ae0, 0x44d3d04, ("^<vt_probe::DepositVote as serde_core::ser::Serialize>::serialize", "Serializer<alloc::vec::Vec<u8>>"), None),
    hsc_policy=(0x420ccf0, 0x420ce28, ("^<vt_probe::HardQuorumPolicy as serde_core::ser::Serialize>::serialize", "Serializer<&mut alloc::vec::Vec<u8>>"), None),
    buffered_vote=(0x44d5d30, 0x44d5f63, ("^<vt_probe::WithdrawalVote as serde_core::ser::Serialize>::serialize", "Serializer<alloc::vec::Vec<u8>>"), None),
)
# rmp-serde buffers a sequence of unknown length in a Serializer over an owned Vec<u8>
# (MaybeUnknownLengthCompound); for that writer the target inlines the rmp writers, so these five
# come from the unpatched build (the one that is the inlined-writers control for the others).
BUFFERED = ("buffered_votes_struct", "buffered_votes_h256", "buffered_votes_sig", "buffered_votes_unit", "buffered_vote", "buffered_deposit_votes_struct", "buffered_deposit_vote")
NO_SEQ = tuple(f for f in FUNCS if f.endswith("_vote")) + ("hsc_policy",)
INLINE_NEVER = (("src/encode/str.rs", "write_str"), ("src/encode/mod.rs", "write_array_len"), ("src/encode/mod.rs", "write_map_len"))


def stage(tmp, l1_map, patch_rmp, patch_newtype=None):
    patch_newtype = patch_rmp if patch_newtype is None else patch_newtype
    vendor = ROOT / "src/node-runtime/vendor"
    shutil.copytree(HERE / "probe", tmp / "probe", ignore=shutil.ignore_patterns("Cargo.toml.in", "l1_map.control.rs"))
    shutil.copyfile(HERE / "probe/base" / l1_map, tmp / "probe/base/src/l1_map.rs")
    shutil.copytree(vendor / "rmp-0.8.15", tmp / "rmp")
    shutil.copytree(vendor / "rmp-serde-1.3.0", tmp / "rmps")
    if patch_rmp:
        # Codegen-context control: the target calls these three rmp writers out of line
        # (0x41c6110, 0x3d50270, 0x3d4f6d0), so the probe keeps them out of line as well.
        for path, name in INLINE_NEVER:
            f = tmp / "rmp" / path
            text = f.read_text()
            old = "\npub fn " + name + "<"
            if not (text.count(old) == 1):
                raise AssertionError(name)
            f.write_text(text.replace(old, "\n" + chr(35) + "[inline(never)]" + old))
    if patch_rmp:
        # The target also calls rmp-serde serialize_f64 out of line (0x4199450, from 0x420ccf0).
        f = tmp / "rmps/src/encode.rs"
        text = f.read_text()
        k = text.index("    fn serialize_f64(")
        f.write_text(text[:k] + "    " + chr(35) + "[inline(never)]" + chr(10) + text[k:])
    if patch_newtype:
        # The target also calls rmp-serde serialize_newtype_variant out of line (0x41ab1d0).
        f = tmp / "rmps/src/encode.rs"
        text = f.read_text()
        k = text.index("    fn serialize_newtype_variant<")
        f.write_text(text[:k] + "    " + chr(35) + "[inline(never)]" + chr(10) + text[k:])
    toml = (HERE / "probe/Cargo.toml.in").read_text().replace("@VEN" + "DOR@", str(vendor)).replace("@" + "RMP@", str(tmp / "rmp")).replace("@" + "RMPS@", str(tmp / "rmps"))
    (tmp / "probe/Cargo.toml").write_text(toml)
    env = dict(os.environ, RUSTFLAGS="-C symbol-mangling-version=v0")
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--manifest-path",
           str(tmp / "probe/Cargo.toml"), "--target-dir", str(tmp / "tgt"), "--bin", "vtmain", "--", "-C", "save-temps"]
    subprocess.run(cmd, check=True, cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    objs = []
    for obj in sorted((tmp / "tgt/release/deps").glob("vtmain-*.vtmain.*-cgu.*.rcgu.o")):
        o = load(obj.read_bytes())
        o["name"] = "lto." + re.sub(r"^[0-9a-f]{1,16}-", "", obj.name.split(".", 2)[2])
        objs.append(o)
    if not (objs):
        raise AssertionError("no post-LTO vtmain objects")
    return objs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError("wrong target")
    view = target_view(image)
    for name, (start, end, _p, _n) in FUNCS.items():
        if not (view["fdes"][start] == end):
            raise AssertionError(("FDE extent", name))
    report = dict(sha256=SHA, rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  probe=dict(), control_no_adapter=dict(), control_inlined_writers=dict(), control_outlined_writers=dict())
    files = dict()
    (ROOT / "work").mkdir(exist_ok=True)
    # The target inlines serialize_newtype_variant for the H256 vote value but not for (), so the
    # H256 votes serializer comes from a second build with that one patch left out.
    INLINE_NEWTYPE = ("withdrawal_votes_h256", "withdrawal_votes_struct", "withdrawal_vote", "deposit_votes_struct", "deposit_vote")
    runs = (("probe", "src/l1_map.rs", True, True), ("probe_inline_newtype", "src/l1_map.rs", True, False),
            ("control_no_adapter", "l1_map.control.rs", True, True), ("control_inlined_writers", "src/l1_map.rs", False, False))
    for key, l1_map, patch, newtype in runs:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            objs = stage(Path(tmp), l1_map, patch, newtype)
            for name, (start, end, pattern, nrel) in FUNCS.items():
                if key == "control_no_adapter" and name in NO_SEQ:
                    continue  # no L1Map inside: this control does not apply
                if name in BUFFERED:
                    if key == "control_no_adapter" or key == "probe_inline_newtype":
                        continue
                    kind = "probe" if key == "control_inlined_writers" else "control"
                    out = find_function(objs, pattern)
                    if kind == "probe":
                        report["probe"][name] = compare(view, image, kind, out, start, end, nrel or len(out["rows"]))
                        report["probe"][name]["build"] = key
                        files[name + ".o.bin"] = out["body"]
                    else:
                        report["control_outlined_writers"][name] = compare(view, image, kind, out, start, end, 0)
                    continue
                if key.startswith("probe") and (name in INLINE_NEWTYPE) != (key == "probe_inline_newtype"):
                    continue
                out = find_function(objs, pattern)
                kind = "probe" if key.startswith("probe") else "control"
                report["probe" if kind == "probe" else key][name] = compare(view, image, kind, out, start, end, nrel or len(out["rows"]))
                if kind == "probe":
                    report["probe"][name]["build"] = key
                    files[name + ".o.bin"] = out["body"]
    # Rule (h): the bodies share the rmp writer callees and each has its own collect_seq callee.
    bind, own = dict(), dict()
    for name, p in report["probe"].items():
        for r in p["relocations"]:
            if r["type"] != 4:
                continue
            if "collect_seq" in r["symbol"]:
                own[name] = (r["symbol"], r["destination"])
            else:
                if not (bind.setdefault(r["symbol"], r["destination"]) == r["destination"]):
                    raise AssertionError(r)
    n = len([f for f in FUNCS if f not in NO_SEQ])  # the vote value and policy serializers have no collect_seq
    if not (len(own) == n and len(set(s for s, _ in own.values())) == n and len(set(d for _, d in own.values())) == n):
        raise AssertionError(own)
    # Call chain read from the target: each validator-set tracker collect_seq calls the votes
    # serializer built from the same type parameters (direct E8 call inside its FDE).
    chain = dict()
    t = view["secs"][".text"]
    for tracker, votes in (("validator_set_row48_a", "validator_set_votes_sig"), ("validator_set_row48_b", "validator_set_votes_unit"), ("withdrawal_row104_b", "withdrawal_votes_h256"), ("withdrawal_row104_a", "withdrawal_votes_struct"),
                          ("validator_set_row48_a", "buffered_votes_sig"), ("validator_set_row48_b", "buffered_votes_unit"), ("withdrawal_row104_b", "buffered_votes_h256"), ("withdrawal_row104_a", "buffered_votes_struct"),
                          ("deposit_row136", "deposit_votes_struct"), ("deposit_row136", "buffered_deposit_votes_struct")):
        src = int(own[tracker][1], 16)
        dst = FUNCS[votes][0]
        blob = image[t["offset"] + src - t["address"]:t["offset"] + view["fdes"][src] - t["address"]]
        hits = [k for k in range(len(blob) - 4) if blob[k] == 0xe8 and src + k + 5 + struct.unpack_from("<i", blob, k + 1)[0] == dst]
        if not (len(hits) == 1):
            raise AssertionError((tracker, votes, hits))
        chain[tracker + ("_buffered" if votes.startswith("buffered") else "")] = dict(collect_seq=hex(src), calls=hex(dst), at=hex(src + hits[0]))
    report["call_chain"] = chain
    report["shared_callees"] = bind
    report["own_collect_seq"] = dict((k, v[1]) for k, v in own.items())
    files["records.json"] = (json.dumps(report, indent=1) + "\n").encode()
    for name, value in files.items():
        if args.write:
            (HERE / name).write_bytes(value)
        if not ((HERE / name).read_bytes() == value):
            raise AssertionError(name + " drift")
    for name, p in report["probe"].items():
        print("probe %s %s..%s: %d B, %d RELA fields (%d B), %d non-relocation differences, %d distinct call targets"
              % (name, p["start"], p["end"], p["bytes"], p["relocation_fields"], p["relocation_bytes"],
                 p["non_relocation_differences"], p["distinct_call_targets"]))
    for key in ("control_no_adapter", "control_inlined_writers", "control_outlined_writers"):
        for name, c in report[key].items():
            print("%s %s: %d B, %d RELA fields, %d non-relocation differences, first at %s"
                  % (key, name, c["bytes"], c["relocation_fields"], c["non_relocation_differences"], c["first_difference"]))
    for name, p in report["probe"].items():
        for r in p["relocations"]:
            print("  %s +0x%04x t%d %s -> %s  %s" % (name, r["offset"], r["type"], r["destination"], r["check"], r["symbol"][:110]))
    for name, c in report["call_chain"].items():
        print("chain %s: collect_seq %s calls %s at %s" % (name, c["collect_seq"], c["calls"], c["at"]))
    for name, d in sorted(report["own_collect_seq"].items()):
        print("own collect_seq %s -> %s" % (name, d))


if __name__ == "__main__":
    main()
