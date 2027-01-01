"""RE-001 #3929. Identify the perp_to_annotation L1Map writer by key and row stride."""
import csv
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
field = runpy.run_path(str(ITEMS/"RE-001-node115-residual-spot-fields/check.py"))
prior, reader, sha = field["prior"], field["reader"], field["sha"]
decode, body = field["decode"], field["body"]
from byte_progress import compare
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

A, COLLECT = 0x2d57020, 0x220c680


def routes(t):
    result = []
    for start, site, target in [(0x2c6bee0, 0x2c6bfcc, 0x226dea0),
                                (0x226dea0, 0x226e0fb, 0x2895bb0),
                                (0x2895bb0, 0x2895d8e, 0x25e8bf0),
                                (0x2895bb0, 0x2895da9, A),
                                (A, 0x2d570ed, COLLECT),
                                (COLLECT, 0x220c7fb, 0x228dee0)]:
        op = decode(t, start)[site]
        assert op.mnemonic == "call" and op.op_str == hex(target) and target in t.fde
        result.append(dict(parent=start, end=t.fde[start], site=site, target=target, call=op.bytes.hex()))
    ins = decode(t, 0x2895bb0)
    lea = ins[0x2895d7f]
    assert lea.mnemonic == "lea" and lea.address + lea.size + lea.disp == 0x5ff644
    assert ins[0x2895d86].op_str == "edx, 0x12" and t.read(0x5ff644, 18) == b"perp_to_annotation"
    assert ins[0x2895d99].op_str == "r15, 0x1e0" and ins[0x2895da3].op_str == "rsi, r15"
    result.append(dict(key="perp_to_annotation", site=lea.address, data=0x5ff644, member_offset=480))
    return result


def inspect(t, root):
    funcs = list(field["functions"](root))
    raw = body(t, A)
    assert len(raw) == 219
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        row, = [r for r in csv.reader(f, delimiter="\t") if r[0] == hex(A)]
        assert row[1:4] == [hex(t.fde[A]), "219", ""] and not row[-1]
    (sym, code, ops, obj), = [f for f in funcs if "L1Map" in f[0] and "9serialize" in f[0]]
    (q, kind, add, callee), = ops
    assert (q, kind, add) == (206, 4, -4) and "collect_seq" in callee
    mask = prior["fields"](ops)
    stats = compare(code, raw, mask)
    assert stats["relocation_qualified"] and code[q:q+4] == bytes(4)
    assert t.dest(A, mask[0]) == COLLECT
    assert code[:q]+(COLLECT-A-q+add).to_bytes(4, "little", signed=True)+code[q+4:] == raw
    assert t.b.count(raw) == 1
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        slot = q <= i < q+4
        assert compare(code, bad, mask)["relocation_qualified"] == slot
        if slot:
            assert A+q+4+int.from_bytes(bad[q:q+4], "little", signed=True) != COLLECT
    other = 0x2d57470
    assert not compare(code, body(t, other), mask)["relocation_qualified"]
    for address, stride in [(A, 120), (other, 56)]:
        products = [i for i in decode(t, address).values() if i.mnemonic == "imul"]
        assert len(products) == 3 and all(i.operands[-1].imm == stride for i in products)
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    r = dict(start=A, end=t.fde[A], symbol=sym, source_offset=0, source_body_sha256=sha(code),
             target_body_sha256=sha(raw), target_hex=raw.hex(), relocations=mask, comparison=stats,
             frame=prior["frame"](obj, sym, image.frame(A)))
    (_, helper, _, _), = [f for f in funcs if f[0] == callee]
    child = dict(target=COLLECT, symbol=callee, source_size=len(helper), target_size=len(body(t, COLLECT)))
    return code, dict(target_sha256=reader.SHA, records=[r], callers=routes(t), collect=child)


def register(doc, files):
    assert HERE.parent == ITEMS
    src, ev = map(str, files)
    r, = doc["records"]
    key = "node115-residual-annotation-map-2d57020"
    for w in load()["windows"]:
        if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > A:
            assert w["id"] == key
    window = dict(id=key, component="foundation", target="node115", start=A, end=r["end"], evidence=ev,
                  label="L1Map Serialize for perp_to_annotation (0x2d57020)",
                  boundary_basis="Complete FDE, key and caller, STT_FUNC and matching unwind",
                  source_kind="Rust 1.95.0 ThinLTO L1Map probe with 120-byte rows",
                  source=dict(path=src, offset=0, length=219, encoding="binary",
                              body_sha256=r["source_body_sha256"]),
                  target_body_sha256=r["target_body_sha256"],
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    upsert_windows([window], shard="research/byte-windows/fp-foundation.json",
                   evidence={str(p): sha(b) for p, b in files.items()})


if __name__ == "__main__":
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])
    t = reader.Target()
    left, right = map(Path, sys.argv[1:3])
    assert left.resolve() != right.resolve()
    blob, doc = inspect(t, left)
    assert (blob, doc) == inspect(t, right)
    files = {HERE/"bodies.bin": blob, HERE/"comparison.json": (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()}
    for path, data in files.items():
        if sys.argv[3:]:
            path.write_bytes(data)
        assert path.read_bytes() == data
        print(sha(data), path.name)
    print("Linux x86-64 #115", reader.SHA)
    print(hex(A), doc["records"][0]["comparison"])
    print(doc["collect"])
    print("Both builds agree. Wrong stride, byte mutations, redirects and frame truncation rejected.")
    if sys.argv[3:] == ["--register"]:
        register(doc, files)
