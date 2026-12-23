"""RE-011 #3922. Verify CacheDB basic and commit over the account store. MIT."""
import argparse
import collections
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
MACRO = HERE.parent / "RE-011-i3922-evm-rpc-server-macro"
sys.path.insert(0, str(MACRO))
import extract
from link import Linker, load
spec = importlib.util.spec_from_file_location("macro_check", MACRO / "verify.py")
macro = importlib.util.module_from_spec(spec)
spec.loader.exec_module(macro)
sys.path.insert(0, str(HERE.parent / "RE-011-i3922-using-big-blocks"))
from verify import digest, readers, require, unwind
from key import name
import byte_progress
import vaults_registry_i3925 as registry

# start: (variant, symbol parts, label)
WANT = {
    0x294e890: ("a", ("13revm_database", "12in_memory_db", "7CacheDB", "8Database5basic"),
                "revm-database 41.0.0 CacheDB<&EvmDb>::basic account lookup"),
    0x2950340: ("b", ("13revm_database", "12in_memory_db", "7CacheDB", "14DatabaseCommit6commit"),
                "revm-database 41.0.0 CacheDB<&EvmDb>::commit of an account change map"),
}
BIN, DOC = HERE / "bodies.bin", HERE / "records.json"


# foldhash's per-hasher counter, a local-exec thread-local in both builds and in the node
SEED = "PER_HASHER_NONDETERMINISM"


# An instruction such as `shufpd xmm1, [rip + x], 2` ends in an immediate byte after the
# field, so its addend is one lower. The shared extractor reads that as the constant before
# the right one. Give these fields their own form, so that the right constant is compared.
IMM8 = 1002
extract.KIND[IMM8] = "pc32i8"
plain_relocs, plain_status = extract.Object.relocs, Linker.status


def relocs(self, sh, lo, hi):
    for off, kind, add, si in plain_relocs(self, sh, lo, hi):
        _, _, _, to, val, _ = self.syms[si]
        flags, unit = (self.S[to][2], self.S[to][9]) if 0 < to < len(self.S) else (0, 0)
        if kind == 2 and flags & 0x30 == 0x10 and unit == 16 and (val + add + 5) % unit == 0:
            kind, add = IMM8, add + 5
        yield off, kind, add, si


def status(self, n, base, r):
    if r[1] == "pc32i8":
        r = [r[0], "pc32", *r[2:5], r[5] - 1, r[6]]
    return plain_status(self, n, base, r)


extract.Object.relocs, Linker.status = relocs, status


def measure(func, a, image, target):
    """Whole frame and body. As key.measure, and it accepts TPOFF32 (23) for the hasher counter."""
    obj, names, sec, pos, size = func
    body, mask = obj.body(sec, pos, size)
    code = image.read(a, image.fdes[a] - a, ".text")
    want, have = target.frame(a), obj.frame(sec, pos)
    require(size == len(code) == want["range"], "extent")
    # LLVM aligns the last frame of an object to eight bytes, so it may end in four more DW_CFA_nop.
    nops = len(have["cfa"]) - len(want["cfa"])
    require(nops in (0, 4) and have["cfa"] == want["cfa"] + bytes(nops), "CFA program")
    have = dict(have, cfa=want["cfa"])
    require(not unwind.differences(have, want) and have["sites"] == want["sites"]
            and have["filters"] == want["filters"], f"{a:#x} frame mismatch")
    require(unwind.differences(dict(have, range=size - 1), want) == ["range"], "short FDE")
    require(unwind.differences(dict(have, cfa=have["cfa"][:-3] + b"\x0e\0\0"), want) == ["cfa"], "CFA control")
    fields, slots = [], set()
    for offset, width in mask:
        kind, index, addend = obj.relocations(sec)[pos + offset]
        require(width == 4 and kind in (2, 4, 9, 23), f"RELA {a:#x} {kind} {addend}")
        if kind == 23:
            require(addend == 0 and SEED in obj.text(obj.syms[index][0]), "thread-local symbol")
            slots.add(struct.unpack_from("<i", code, offset)[0])
        fields.append(dict(offset=offset, kind=kind, addend=addend))
    require(len(slots) <= 1 and all(s < 0 for s in slots), "thread-local fields disagree")
    stats = byte_progress.compare(body, code, fields)
    require(stats["relocation_qualified"], f"{a:#x} {stats['non_relocation_difference_offsets'][:8]}")
    require(not byte_progress.compare(body, bytes([code[0] ^ 1]) + code[1:], fields)["relocation_qualified"], "opcode")
    return dict(start=a, end=a + size, source_offset=0, symbol=name(names[0]),
                source_body_sha256=digest(body), target_body_sha256=digest(code),
                fde=want["fde"], cie=want["cie_va"], lsda=want["lsda_va"], sites=want["sites"],
                filters=want["filters"], relocations=fields, thread_local=sorted(slots),
                trailing_cfa_nops=nops, **stats), body, code


def compare(folder, variant, image, target, elf):
    require((folder / "Cargo.lock").read_bytes() == (HERE / "Cargo.lock").read_bytes(), "lock")
    require((folder / "src/company.rs").read_bytes() == (HERE / f"ballast/{variant}.rs").read_bytes(), "variant")
    deps = folder / "target/release/deps"
    objects = [unwind.Object(p.read_bytes()) for p in sorted(deps.glob(
        "evm_rpc_api-*evm_rpc_api*.rcgu.o.rcgu.o")) if "no-opt" not in p.name]
    funcs = [(obj, *f) for obj in objects for f in obj.functions()]
    starts = [a for a in WANT if WANT[a][0] == variant]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        extract.main(str(deps / "evm_rpc_api-*.rcgu.o"), tmp, starts)
        nodes, blob = load(tmp)
    linked = {r["start"]: r for r in macro.rows(elf, nodes, blob, starts)}
    out = []
    for a in starts:
        size = image.fdes[a] - a
        roots = [f for f in funcs if f[-1] == size and any(all(p in s for p in WANT[a][1]) for s in f[1])]
        roots.sort(key=lambda f: f[1][0])
        require(roots, f"{a:#x} no compiled function")
        row, body, code = measure(roots[0], a, image, target)
        require(len({f[0].body(*f[2:])[0] for f in roots}) == 1, "instances differ")
        edges = linked.get(a)
        require(edges and edges["source_body_sha256"] == digest(body), f"{a:#x} graph identity")
        for field, edge in zip(row["relocations"], edges["relocations"], strict=True):
            if edge["kind"] == IMM8:
                require(edge["result"] == "equal", "constant before an immediate")
                edge.update(kind=2, addend=edge["addend"] - 5)
            require(all(field[k] == edge[k] for k in field), "ELF relocation drift")
            require(edge["result"] != "wrong", "wrong reference")
            field.update(edge)
        require(row["relocations"] and not byte_progress.compare(
            body, code, row["relocations"][1:])["relocation_qualified"], "omitted relocation")
        # Changing the code, or a data object that the code refers to, must lose the function.
        node = next(n for n in nodes if n["code"] and n["sha256"] == digest(body))
        data = sorted({r[4] for r in node["relocations"]
                       if r[4] is not None and r[4] >= 0 and not nodes[r[4]]["code"] and nodes[r[4]]["size"]})
        for at in [node["offset"]] + [nodes[n]["offset"] for n in data]:
            if at in {nodes[n]["offset"] + r[0] for n in data for r in nodes[n]["relocations"]}:
                continue
            bad = bytearray(blob)
            bad[at] ^= 1
            require(a not in {r["start"] for r in macro.rows(elf, nodes, bytes(bad), [a])}, f"corruption {at}")
        row["checked_data_objects"] = len(data)
        out.append((row, body))
    return out


def register(rows):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    windows = []
    for i, row in enumerate(rows):
        a = row["start"]
        ident = f"node115-fp-i3922-cache-db-{a:x}"
        for w in registry.load()["windows"]:
            if w["target"] == "node115" and w["start"] < row["end"] and a < w["end"]:
                require(w["id"] == ident, f"overlap {w['id']}")
        windows.append(dict(
            id=ident, component="evm-rpc", dependency="vendored-crates", target="node115", start=a, end=row["end"],
            label=f"{WANT[a][2]} ({a:#x})", target_body_sha256=row["target_body_sha256"],
            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            source_kind="Published revm-database code over a declared account store, unplaced ThinLTO object",
            boundary_basis="Whole #115 FDE and LSDA rows in check.py",
            evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"])))
    registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for n in ("a1", "b1", "a2", "b2"):
        parser.add_argument(n, type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    require(len({p.resolve() for p in (args.a1, args.b1, args.a2, args.b2)}) == 4, "distinct builds")
    image, target, elf = readers.Image(), unwind.load_target(), macro.Target()
    got = [sorted(compare(a, "a", image, target, elf) + compare(b, "b", image, target, elf),
                  key=lambda r: r[0]["start"]) for a, b in ((args.a1, args.b1), (args.a2, args.b2))]
    require(got[0] == got[1], "build drift")
    blob, rows = b"", []
    for row, body in got[0]:
        row["source_offset"] = len(blob)
        blob += body
        rows.append(row)
    data = (json.dumps(dict(target_sha256=readers.SHA, records=rows), indent=1, sort_keys=True) + "\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(blob)
    require(DOC.read_bytes() == data and BIN.read_bytes() == blob, "packet drift")
    print("RE-011 #3922 node #115", readers.SHA)
    for row in rows:
        c = collections.Counter(r["result"] for r in row["relocations"])
        print(hex(row["start"]), hex(row["end"]), row["bytes"], "raw equal", row["raw_equal_bytes"],
              "outside fields", row["equal_non_relocation_bytes"], "fields", len(row["relocations"]),
              dict(sorted(c.items())), "LSDA rows", len(row["sites"] or []), "data objects", row["checked_data_objects"],
              "thread-local", row["thread_local"], "extra CFA nops", row["trailing_cfa_nops"])
        print(" ", row["symbol"])
        for t, r in sorted({(r["target"] or 0, r["symbol"]) for r in row["relocations"] if r["result"] == "differs"}):
            print("  differs", hex(t), r)
    print("two builds of each variant equal; code, data, frame and omitted-field controls rejected")
    if args.register:
        register(rows)
