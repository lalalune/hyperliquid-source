#!/usr/bin/env python3
"""Rebuild and compare the #115 Exchange user lookup (clearinghouse and spot user maps).

verify.py --build DIR      cargo build of harness/ into DIR (post-ThinLTO objects kept with -C save-temps)
verify.py --write DIR      take the bodies from DIR, compare them with #115, write bodies.bin and records.json
verify.py --register       add records.json windows to the registry shard and pin the evidence digests
verify.py --check [DIR]    recheck the saved packet; with DIR also require that a fresh build reproduces it
"""
import argparse, glob, hashlib, json, os, re, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402
from elftools.elf.relocation import RelocationSection  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WRITE = 0x45927A0
PREFIX = "node115-i3928-exchange-user-known-"
# Each window: #115 extent, the Exchange field offset its loop reads (clearinghouse Vec pointer) and its layout.
WINDOWS = [
    (0x2C6EB00, 0x2C6ECA7, 0x7C8, "Exchange<A> layout 1 (clearinghouses Vec at +0x7c0)"),
    (0x55FF610, 0x55FF7B7, 0x1338, "Exchange<A> layout 2 (clearinghouses Vec at +0x1330, 0xb70 bytes later)"),
    (0x55FF7C0, 0x55FF967, 0x7C8, "Exchange<A> layout 1, second copy (clearinghouses Vec at +0x7c0)"),
]
# The harness callee in each call field must name the same #115 function in every window.
CALLEES = {"hash": 0x4717440, "find_user_states": 0x3EE6740, "find_spot_users": 0x3EE69C0}

def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def hasher_writes_key_only(read):
    start, n = CALLEES["hash"], 0x80
    body = read(start, n)
    writes = [i for i in range(n - 4)
              if body[i] == 0xE8 and start + i + 5 + struct.unpack_from("<i", body, i + 1)[0] == WRITE]
    assert len(writes) == 1 and body[writes[0] - 8:writes[0] - 3] == bytes.fromhex("ba14000000"), writes
    print("hasher 0x%x: one DefaultHasher::write call (0x%x) at +0x%x with edx=0x14, no length prefix"
          % (start, WRITE, writes[0]))



def target():
    path = ROOT / "artifacts/node/115/hl-node"
    raw = path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA, "wrong target binary"
    with path.open("rb") as f:
        text = ELFFile(f).get_section_by_name(".text")
        va, off = text["sh_addr"], text["sh_offset"]
    return lambda a, n: raw[off + a - va:off + a - va + n]


def fde_end(start):
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
        elf = ELFFile(f)
        hdr, eh = elf.get_section_by_name(".eh_frame_hdr"), elf.get_section_by_name(".eh_frame")
        b, d = hdr.data(), eh.data()
        for i in range(struct.unpack_from("<I", b, 8)[0]):
            a, fde = struct.unpack_from("<ii", b, 12 + 8 * i)
            if a + hdr["sh_addr"] == start:
                return start + struct.unpack_from("<I", d, fde + hdr["sh_addr"] - eh["sh_addr"] + 12)[0]
    return None


def build(out):
    env = dict(os.environ, CARGO_TARGET_DIR=str(Path(out).resolve()), CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps")
    manifest = (HERE / "harness/Cargo.toml").relative_to(ROOT)
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path", str(manifest)]
    print("$ CARGO_INCREMENTAL=0 RUSTFLAGS=\"-C save-temps\" " + " ".join(cmd))
    subprocess.run(cmd, env=env, check=True, cwd=ROOT)


def symbol_name(elf, sym):
    """A section symbol stands for the function its -ffunction-sections section holds."""
    if sym["st_info"]["type"] == "STT_SECTION":
        return elf.get_section(sym["st_shndx"]).name
    return sym.name


def functions(objdir):
    """Every user_known body in the post-ThinLTO objects, with its relocation fields."""
    out = []
    for p in sorted(glob.glob(str(Path(objdir) / "release/deps/exchange_user_maps-*.o"))):
        with open(p, "rb") as f:
            e = ELFFile(f)
            st = e.get_section_by_name(".symtab")
            if st is None:
                continue
            syms = list(st.iter_symbols())
            rel = {}
            for s in e.iter_sections():
                if isinstance(s, RelocationSection):
                    for r in s.iter_relocations():
                        rel.setdefault(s["sh_info"], []).append(r)
            for s in syms:
                if s["st_info"]["type"] != "STT_FUNC" or "10user_known" not in s.name or not s["st_size"]:
                    continue
                i, o, n = s["st_shndx"], s["st_value"], s["st_size"]
                body = e.get_section(i).data()[o:o + n]
                fields = [{"offset": r["r_offset"] - o, "width": 4, "type": r["r_info_type"], "addend": r["r_addend"],
                           "symbol": symbol_name(e, syms[r["r_info_sym"]])} for r in rel.get(i, []) if o <= r["r_offset"] < o + n]
                out.append((s.name, body, sorted(fields, key=lambda x: x["offset"])))
    return out


def callee_role(symbol):
    if "4hash17h" in symbol:
        return "hash"
    if "RawTable" in symbol and "4find" in symbol:
        return "find"
    return None


def compare(read, fn, start, end, disp):
    name, body, fields = fn
    tgt = read(start, end - start)
    if len(body) != len(tgt) or struct.pack("<I", disp) not in body:
        return None
    relocs = [{k: f[k] for k in ("offset", "width", "type", "addend")} for f in fields]
    r = byte_progress.compare(body, tgt, relocs)
    if not r["relocation_qualified"]:
        return None
    calls = [{"offset": f["offset"], "harness_symbol": f["symbol"], "role": callee_role(f["symbol"]),
              "node115_callee": hex(start + f["offset"] + 4 + struct.unpack_from("<i", tgt, f["offset"])[0])}
             for f in fields]
    return r, relocs, calls, tgt


def write(objdir):
    read, fns = target(), functions(objdir)
    pool, records = b"", []
    for start, end, disp, layout in WINDOWS:
        assert fde_end(start) == end, "FDE bounds " + hex(start)
        hits = [(fn, c) for fn in fns for c in [compare(read, fn, start, end, disp)] if c]
        assert len(hits) == 1, "expected one matching body for " + hex(start)
        (name, body, fields), (r, relocs, calls, tgt) = hits[0]
        assert [c["node115_callee"] for c in calls if c["role"] == "hash"] == [hex(CALLEES["hash"])] * 2, calls
        assert [c["node115_callee"] for c in calls if c["role"] == "find"] == [
            hex(CALLEES["find_user_states"]), hex(CALLEES["find_spot_users"])], calls
        assert len(calls) == 4, calls
        records.append({
            "id": PREFIX + format(start, "x"), "start": start, "end": end, "start_hex": hex(start), "end_hex": hex(end),
            "bytes": end - start, "layout": layout, "compiled_symbol": name, "source_offset": len(pool),
            "source_body_sha256": hashlib.sha256(body).hexdigest(), "target_body_sha256": hashlib.sha256(tgt).hexdigest(),
            "raw_equal_bytes": r["raw_equal_bytes"], "relocation_qualified": r["relocation_qualified"],
            "relocations": relocs, "calls": calls})
        pool += body
        print(hex(start), hex(end), end - start, "raw-equal", r["raw_equal_bytes"], "relocation-qualified",
              r["relocation_qualified"], "call fields", len(relocs), "->", [c["node115_callee"] for c in calls])
    (HERE / "bodies.bin").write_bytes(pool)
    doc = {"work_item": HERE.name, "issue": 3928, "component": "exchange", "compiler": "rustc 1.95.0 (59807616e 2026-04-14)",
           "target_binary": SHA, "bodies_sha256": hashlib.sha256(pool).hexdigest(), "records": records}
    (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")


def register():
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
    rel = HERE.relative_to(ROOT).as_posix()
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text())
    shard = [s for s in index["shards"] if re.fullmatch(r"fp-exchange(-\d+)?\.json", s.rsplit("/", 1)[1])][-1]
    rows = []
    for i, w in enumerate(doc["records"]):
        rows.append({
            "id": w["id"],
            "label": "Exchange user lookup: true when any clearinghouse user map or the spot user map holds the address "
                     "(IndexMap<H160, _>::contains_key inlined), " + w["layout"] + " (0x%x)" % w["start"],
            "component": "exchange", "target": "node115", "start": w["start"], "end": w["end"],
            "target_body_sha256": w["target_body_sha256"],
            "source": {"path": rel + "/bodies.bin", "encoding": "binary", "offset": w["source_offset"],
                       "length": w["end"] - w["start"], "body_sha256": w["source_body_sha256"]},
            "source_kind": "first-party clean-room rebuild",
            "boundary_basis": "Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length",
            "evidence": rel + "/records.json",
            "relocations": {"path": rel + "/records.json", "pointer": ["records", i, "relocations"]}})
    text = (ROOT / shard).read_text()
    data = json.loads(text)
    data["windows"] = [w for w in data["windows"] if not w["id"].startswith(PREFIX)] + rows
    pretty = text.startswith("{\n")
    (ROOT / shard).write_text((json.dumps(data, indent=2) if pretty else json.dumps(data, separators=(",", ":"))) + "\n")
    for name in ("bodies.bin", "records.json"):
        index["evidence_sha256"][rel + "/" + name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n")
    print("registered", len(rows), "windows in", shard)


def check(objdir=None):
    read = target()
    doc = json.loads((HERE / "records.json").read_text())
    pool = (HERE / "bodies.bin").read_bytes()
    assert hashlib.sha256(pool).hexdigest() == doc["bodies_sha256"]
    assert len(doc["records"]) == len(WINDOWS)
    hasher_writes_key_only(read)
    for w, (start, end, disp, layout) in zip(doc["records"], WINDOWS):
        assert (w["start"], w["end"]) == (start, end) and fde_end(start) == end
        body = pool[w["source_offset"]:w["source_offset"] + end - start]
        tgt = read(start, end - start)
        assert hashlib.sha256(body).hexdigest() == w["source_body_sha256"]
        assert hashlib.sha256(tgt).hexdigest() == w["target_body_sha256"]
        r = byte_progress.compare(body, tgt, w["relocations"])
        assert r["relocation_qualified"] and r["raw_equal_bytes"] == w["raw_equal_bytes"]
        masked = {x["offset"] + i for x in w["relocations"] for i in range(4)}
        for i in range(len(body)):
            if i not in masked:
                flipped = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
                assert not byte_progress.compare(flipped, tgt, w["relocations"])["relocation_qualified"], (hex(start), i)
        print(hex(start), "ok: raw-equal", r["raw_equal_bytes"], "of", end - start,
              "; all", end - start - len(masked), "unmasked one-bit flips rejected")
    if objdir:
        fresh = {hashlib.sha256(b).hexdigest() for _, b, _ in functions(objdir)}
        for w in doc["records"]:
            assert w["source_body_sha256"] in fresh, "rebuild does not reproduce " + w["id"]
        print("fresh build reproduces", len(doc["records"]), "bodies")


VARIANTS = [
    ("codegen-units 16", "Cargo.toml", "codegen-units = 2", "codegen-units = 16"),
    ("borrowed key, no per-map copy", "src/ex.rs", "ch.has_user(*user)) || self.spot_has_user(*user)",
     "ch.user_states.contains_key(user)) || self.spot_users.contains_key(user)"),
]


def variants(workdir):
    """Rebuild with one source or profile change at a time; none may reproduce the #115 bodies."""
    import shutil
    read = target()
    for title, rel, old, new in VARIANTS:
        d = Path(workdir).resolve() / re.sub(r"[^a-z0-9]+", "-", title.lower())
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(HERE / "harness", d / "harness")
        toml = (d / "harness/Cargo.toml").read_text().replace("../../../../", str(ROOT) + "/")
        (d / "harness/Cargo.toml").write_text(toml)
        f = d / "harness" / rel
        text = f.read_text()
        assert text.count(old) == 1, title
        f.write_text(text.replace(old, new))
        env = dict(os.environ, CARGO_TARGET_DIR=str(d / "t"), CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--quiet", "--manifest-path",
                        str(d / "harness/Cargo.toml")], env=env, check=True, stderr=subprocess.DEVNULL)
        fns = functions(d / "t")
        hits = [(s, e) for s, e, disp, _ in WINDOWS for fn in fns if compare(read, fn, s, e, disp)]
        print("variant", repr(title), "user_known sizes", sorted(len(b) for _, b, _ in fns), "matching windows", len(hits))
        assert not hits, title
        shutil.rmtree(d)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", metavar="DIR")
    ap.add_argument("--write", metavar="DIR")
    ap.add_argument("--variants", metavar="DIR")
    ap.add_argument("--register", action="store_true")
    ap.add_argument("--check", nargs="?", const="", metavar="DIR")
    a = ap.parse_args()
    if a.build:
        build(a.build)
    if a.write:
        write(a.write)
    if a.variants:
        variants(a.variants)
    if a.register:
        register()
    if a.check is not None:
        check(a.check or None)
