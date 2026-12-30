"""RE-009 #3910. Follow storage writer cleanup into Vec<SystemTxWire>."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
source = ROOT / "research/work-items/RE-009-i3910-archive-cleanup/census.py"
spec = importlib.util.spec_from_file_location("cleanup", source)
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)
from check import SHA, addresses, one, require, sha, word
from visitor import compare, data, function, read, secs

WINDOW_PREFIX = "node115-storage-archive-system-drop-"
PRIMARY, TWIN = 0x5b4df60, 0x3da4d20
# Row, vector wrapper, item, transaction, optional receipt and log.
COPIES = {
    PRIMARY: (0x57e3180, 0x57e52c0, 0x5b20f70, 0x5b1ccc0, 0x5b244d0, 0x5b1cfa0),
    TWIN: (0x3fbb420, 0x3f43800, 0x3d916f0, 0x3d8e650, 0x3d93e60, 0x3d8e8d0),
}
md = Cs(CS_ARCH_X86, CS_MODE_64)


def edge(start, size, pc, dest):
    require(old.extent(start) == size, "caller extent")
    ins = list(md.disasm(read(start, size), start))
    require(sum(i.size for i in ins) == size, "short decode")
    op = one(i for i in ins if i.address == pc)
    require(op.bytes[0] == 232 and op.mnemonic == "call" and
            pc + 5 + word(op.bytes, 1) == dest, "call")
    return [hex(start), hex(pc), op.bytes.hex(), hex(dest)]


def relocate(raw, refs, va, bindings):
    out = bytearray(raw)
    for off, (sym, kind, add) in refs.items():
        dest = bindings[sym]
        require(kind == (9 if dest in (0x64df4a0, 0x64df4c0) else 4) and add == -4, "RELA")
        struct.pack_into("<i", out, off, dest + add - va - off)
    return bytes(out)


def evidence(obj, folder):
    table = old.symbols(obj)
    wrapper = one(k for k in table if "Vec$LT$node115_archive_block..wire..SystemTxWire$GT$" in k
                  and "drop_in_place" in k and table[k] == 94)
    vec = function(folder, wrapper)[1][8][0]
    require("alloc..vec..Vec" in vec and "4drop17h" in vec and table[vec] == 431, "vector")
    raw, refs, fde, lsda = function(folder, vec)
    require(len(refs) == 11 and len(raw) == 431, "vector object")
    # The item and vector reference the same three field destructors.
    item = refs[0x190][0]
    require("wire..SystemTxWire" in item and table[item] == 279, "item")
    item_refs = function(folder, item)[1]
    tx, opt, log = (item_refs[o][0] for o in (0xd, 0xbb, 0xdd))
    require([refs[o][0] for o in (0x65, 0x125, 0x14e)] == [tx, opt, log] and
            "transaction..TransactionWire" in tx and "Option$LT$node115_archive_block..wire..ReceiptWire" in opt
            and "alloy_primitives..log..Log" in log, "field symbol agreement")
    mask = {i+j for i in refs for j in range(4)}
    hits = [a for a in old.FDE if old.extent(a) == len(raw) and
            all(i in mask or x == y for i, (x, y) in enumerate(zip(raw, read(a, len(raw)))))]
    require(hits == [TWIN, PRIMARY], "copy inventory")
    dyn, resume = addresses(data, secs)
    panic = one(s for s in {k for k, _, _ in refs.values()} if "panic_in_cleanup" in s)
    runtime = {"_rjem_sdallocx": 0x64df4a0, panic: 0x64df4c0, "_Unwind_Resume": resume}
    require(resume == 0x63f0a50 and dyn[0x64df4a0] == ("relative", 0x635de30)
            and dyn[0x64df4c0] == ("relative", 0x1680cab), "dynamic bindings")
    edges = [edge(0x5828a30, 1355, pc, 0x57e3180) for pc in (0x5828eb9, 0x5828f68)]
    results, peer, helpers = [], [], []
    for va, (row, wrap, el, trans, receipt, lg) in COPIES.items():
        edges += [edge(row, 620, row+0x65, va), edge(row, 620, row+0x244, wrap),
                  edge(wrap, 94, wrap+7, va), edge(el, 279, el+12, trans),
                  edge(el, 279, el+0xba, receipt), edge(el, 279, el+0xdc, lg)]
        bindings = {**runtime, item: el, tx: trans, opt: receipt, log: lg, vec: va}
        for name, addr, n in [(wrapper, wrap, 94), (item, el, 279), (opt, receipt, 220), (log, lg, 57)]:
            require(table[name] == n, "helper STT_FUNC")
            rel, expected, buf = compare(folder, name, addr, n)
            require(relocate(buf, rel, addr, bindings) == expected, "helper placement")
            helpers.append(dict(address=hex(addr), symbol=name, target_sha256=sha(expected),
                                raw=buf.hex(), fields=rel))
        rel, target, body = compare(folder, vec, va, 431)
        require(rel == refs and body == raw, "vector identity")
        wrong = bindings.copy()
        wrong[item] = COPIES[TWIN if va == PRIMARY else PRIMARY][2]
        require(relocate(raw, refs, va, wrong) != target, "wrong copy")
        old.place(obj, vec, va, 431, refs, target, body, bindings, fde, lsda, dyn, 48,
                  results if va == PRIMARY else peer, bytearray())
        record = (results if va == PRIMARY else peer)[0]
        record.update(source_body_sha256=sha(raw), raw_equal=sum(a == b for a,b in zip(raw,target)),
                      placed_sha256=sha(relocate(raw, refs, va, bindings)),
                      relocations=[dict(offset=o, width=4, symbol=s, type=k, addend=a,
                                        destination=hex(bindings[s])) for o,(s,k,a) in refs.items()])
    gap = {}
    for name, va, n in [(tx, 0x5b1ccc0, 637),
                        (one(x for x in table if "drop_in_place$LT$node115_archive_block..EvmArchiveBlock" in x
                             and "checked..CheckedBlock" in x), 0x57e3180, 620)]:
        buf, fields, _, _ = function(folder, name)
        require(len(buf) == table[name] == {637:644, 620:479}[n] and old.extent(va) == n, "negative")
        gap[hex(va)] = dict(native=n, target_sha256=sha(read(va,n)), symbol=name, raw=buf.hex(), fields=fields)
    print("PASS 2 x 431 flips, 2 x 11 redirects, wrong item copies, shift and truncation")
    print("Unmatched transaction 644/637 and checked row 479/620. Register only", hex(PRIMARY))
    return dict(target_sha256=SHA, records=results, peer_control=peer, helpers=helpers,
                extent_negatives=gap, edges=edges), raw


def main(args):
    deps = args.build/"release/deps"
    objs = deps.glob("block_join-*.node115_archive_block-*.rcgu.o.rcgu.o")
    obj = one(p for p in objs if any(n == 431 and "alloc..vec..Vec" in k and "4drop17h" in k
                                    for k,n in old.symbols(p).items()))
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        path = Path(tmp)/obj.name
        path.symlink_to(obj.resolve())
        doc, raw = evidence(path, Path(tmp))
    for file, buf in [("bodies.bin",raw), ("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if args.write:
            (HERE/file).write_bytes(buf)
        require((HERE/file).read_bytes() == buf, file)
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = 'Archive block Vec<SystemTxWire> Drop::drop'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", dependency="rust-alloc", target="node115",
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO alloc with node115-archive-block",
                            boundary_basis="Complete ELF FDE, STT_FUNC, xrefs, CIE and CFI",
                            source=dict(path=b, encoding="binary", offset=r["source_offset"],
                                        length=end-start, body_sha256=r["source_body_sha256"]),
                            relocations=dict(path=c, pointer=["records",len(windows),"relocations"])))
    return dict(windows=windows, evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    old = index.read_bytes()
    require(shard.relative_to(ROOT).as_posix() in json.loads(old)["shards"], "storage shard")
    register(HERE)
    doc, storage = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
    new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(len(new) == 1, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    main(ap.parse_args())
