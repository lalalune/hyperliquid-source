"""Static node #115 signer history comparison. Run only the local Rust unit tests."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

ROOT = HERE.parents[2]
PR = HERE.parent / "RE-012-i3927-gossip-signer-set-fold-543d120"
INNER = HERE.parent / "RE-012-i3927-node-runtime-1226-peers"
ORIGINAL = runpy.run_path(str(PR / "verify.py"))
START = 0x543D120
SHARD = ROOT / "research/byte-windows/dep-node-runtime-signer-fold.json"
# Bind by the role in the independent build. Each selected window must still
# cover the complete helper FDE and reproduce its digest.
BINDINGS = [
    (91, 9, "7weights", "staking-3928-dec24", "node115-staking-weight-boost-4224b30"),
    (182, 4, "11insert_keys", "seven-node-runtime-01-1226", "s1226-node-runtime-01-543d2b0"),
    (276, 4, "15bt_next_back_cp", "dep-rust-alloc-02", "node115-w20-sysroot-mono-514e680"),
]


def digest(data):
    return sha256(data).hexdigest()


def check(ok, why):
    if not ok:
        raise ValueError(why)


def build(test=False):
    with tempfile.TemporaryDirectory() as folder:
        def rustc(flags, name):
            subprocess.run([*ORIGINAL["RUSTC"], *flags, str(HERE / name)], cwd=folder,
                           env=ORIGINAL["clean_env"](), check=True)
        rustc(ORIGINAL["BASE_FLAGS"], "base.rs")
        flags = ["--extern", "base=libbase.rlib"]
        if test:
            rustc(["--edition=2024", "--test", "-O", "-Coverflow-checks=yes", *flags, "-o", "unit"], "main.rs")
            result = subprocess.run([str(Path(folder) / "unit")], check=True, capture_output=True, text=True)
            check("8 passed" in result.stdout, "behavior tests")
            return sorted(s for s in result.stdout.splitlines() if s.startswith("test ") and s.endswith(" ... ok"))
        rustc([*ORIGINAL["MAIN_FLAGS"], *flags], "main.rs")
        objs = sorted(Path(folder).glob("signers*.rcgu.o"))
        return ORIGINAL["extract_obj"]([p.read_bytes() for p in objs])[1:]


def resolve(node, relocs):
    rows = []
    for (pos, kind, add, symbol), (offset, ty, suffix, shard, key) in zip(relocs, BINDINGS, strict=True):
        check((pos, kind, add) == (offset, ty, -4) and symbol.endswith(suffix), "object symbol or field")
        path = ROOT / "research/byte-windows" / (shard + ".json")
        w, = [w for w in json.loads(path.read_bytes())["windows"] if w["id"] == key]
        addr = w["start"]
        check(w["target"] == "node115" and node.fde(addr)["end"] == w["end"], "callee bounds")
        src = w["source"]
        raw = (ROOT / src["path"]).read_bytes()[src["offset"]:src["offset"]+src["length"]]
        target = node.read(addr, w["end"]-addr)
        check(digest(raw) == src["body_sha256"] and digest(target) == w["target_body_sha256"], "callee hash")
        if suffix == "11insert_keys":
            inner = runpy.run_path(str(INNER / "verify.py"))
            rec, objects = inner["load"]()
            inner["replay"](inner["Node"](), rec, objects)
            index, = [i for i, r in enumerate(rec["models"]) if int(r["address"], 16) == addr]
            check(raw == objects[index]["body"] and len(raw) == 526, "inner fold")
        else:
            check(raw == target, "helper comparison")
        destination = addr
        if kind == 9:
            destination, = [p for p, r in node.rel_dyn.items() if r == (8, addr)]
        rows.append(dict(offset=pos, kind=kind, addend=add, symbol=symbol, destination=destination,
                         target=addr, window=key, target_sha256=digest(target)))
    return rows


def place(body, rows):
    check(len(body) == 387 and len(rows) == 3, "extent or field count")
    out = bytearray(body)
    for row, (off, kind, suffix, _, key) in zip(rows, BINDINGS, strict=True):
        check((row["offset"], row["kind"], row["addend"]) == (off, kind, -4), "field")
        check(row["symbol"].endswith(suffix) and row["window"] == key, "binding")
        check(out[off:off+4] == bytes(4), "nonzero placeholder")
        struct.pack_into("<i", out, off, row["destination"] + row["addend"] - (START + off))
    return bytes(out)


def chain(node):
    # The outer closure takes a reference to the set pointer, not the set value.
    check(node.fde(0x5B2AA70)["end"] == 0x5B2B150, "caller")
    sites = {
        0x5B2ABBE: "4c897c2470",            # [rsp+70] = r15
        0x5B2ABF4: "48c744245802000000",    # [rsp+10+48] = 2
        0x5B2AC0C: "488d7c2410488d742470",  # rdi = &iter, rsi = &set_ptr
        0x543D168: "4889f3",                # rbx = rsi
        0x543D1D2: "4889de",                # rsi = rbx
        0x543D2ED: "488b1e",                # rbx = [rsi]
    }
    for addr, raw in sites.items():
        check(node.read(addr, len(raw)//2) == bytes.fromhex(raw), f"handoff {addr:#x}")
    for site, dest in [(0x5B2AC16, START), (0x543D1D5, 0x543D2B0)]:
        call = node.read(site, 5)
        check(call[0] == 0xE8 and site+5+struct.unpack_from("<i", call, 1)[0] == dest, "direct call")
        sites[site] = call.hex()
    return {hex(k): v for k, v in sites.items()}


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = ORIGINAL["Node"]()
    name, body, relocs, lsda, unwind = build()
    check((name, body, relocs, lsda, unwind) == build(), "different builds")
    check(body == (PR/"bodies.bin").read_bytes(), "outer fold changed")
    rows = resolve(node, relocs)
    placed = place(body, rows)
    frame = node.fde(START)
    check(frame["end"] == START+len(body) and not lsda and frame["lsda"] is None, "outer FDE")
    check(len(unwind) == 57 and unwind == node.unwind(frame["fde"]), "outer unwind instructions")
    target = node.read(START, len(body))
    check(placed == target, "placed body")
    result = ORIGINAL["compare"](body, target, ORIGINAL["fields"](relocs))
    check(result["relocation_qualified"], "unplaced comparison")
    for i, row in enumerate(rows):
        changed = dict(row, destination=rows[(i+1)%3]["destination"])
        check(place(body, rows[:i]+[changed]+rows[i+1:]) != target, "wrong callee accepted")
    tests = build(test=True)
    sources = [HERE/"main.rs", HERE/"base.rs", PR/"harness/src/main.rs", PR/"harness/base/src/lib.rs"]
    record = dict(node_sha256=ORIGINAL["SHA"], symbol=name, start=START, end=frame["end"],
                  inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in sources},
                  unplaced=digest(body), before=result, fields=rows, placed=digest(placed),
                  unwind=unwind.hex(), handoff=chain(node), tests=tests)
    entry = dict(id="node115-runtime-signer-fold-543d120", target="node115", component="node-runtime",
                 dependency="rust-core", label="Map::fold over two recent checkpoint projections",
                 start=START, end=frame["end"], target_body_sha256=digest(placed),
                 source=dict(path=str((HERE/"placed.bin").relative_to(ROOT)), encoding="binary",
                             offset=0, length=len(placed), body_sha256=digest(placed)),
                 source_kind="Rust 1.95.0 Map::fold with three verified x86-64 relocation fields placed",
                 boundary_basis="Complete FDE, matching Rust object symbol and unwind instructions, no LSDA",
                 evidence=str((HERE/"records.json").relative_to(ROOT)))
    shard = dict(schema_version=1, windows=[entry])
    for path, data in [(HERE/"records.json", record), (HERE/"placed.bin", placed), (SHARD, shard)]:
        buf = data if isinstance(data, bytes) else (json.dumps(data, indent=2)+"\n").encode()
        if args.write:
            path.write_bytes(buf)
        check(path.read_bytes() == buf, path.name)
    print("RE-012 #3927 Linux x86-64 node #115", ORIGINAL["SHA"])
    print(subprocess.check_output([*ORIGINAL["RUSTC"], "-V"], text=True).strip())
    print("Two equal builds, 57 unwind bytes, no LSDA, 3 substituted destinations rejected")
    for r in rows:
        print(r["offset"], r["window"], hex(r["destination"]), hex(r["target"]))
    print("Raw equal", result["raw_equal_bytes"], "before placement,", len(placed), "after", digest(placed))
    print(*tests, sep="\n")


if __name__ == "__main__":
    main()
