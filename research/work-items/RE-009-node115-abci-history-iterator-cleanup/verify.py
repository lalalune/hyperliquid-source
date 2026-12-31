"""RE-009 history tree cleanup, node #115. Static object and unwind comparison."""
import argparse
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-entry-cleanup/verify.py"))
r, unwind = base["r"], base["unwind"]
require, sha, compare = r.require, r.sha, r.compare
ITER = "map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h"
ENTRY = "drop_in_place$LT$dropvar..Entry$GT$17h"
GUARD = "DropGuard$LT$u64$C$dropvar..Entry"
TREE, DRAIN = base["TREE"], base["DRAIN"]
INNER = "drop_in_place$LT$alloc..collections..btree..map..BTreeMap$LT$$u5b$u8"
COLLECT = "SpecFromIter$LT$T$C$I$GT$$GT$9from_iter17h"


def rebuild(path, count, source):
    r.build(source, path, ["-Ccodegen-units=" + str(count), "-Clto=thin"])


def audit(out, write):
    t = r.Target()
    print("RE-009 #3923 node #115", sha(t.data))
    plt, glob = r.imports(t), r.globs(t)
    src = HERE / "dropvar.rs"
    three, two, repeat = (out / name for name in ("three", "two", "repeat"))
    for directory, count in ((three, 3), (two, 2), (repeat, 3)):
        rebuild(directory, count, src)
    def find(folder, token, size):
        return base["unit"](folder, token, size)
    def named(symbol):
        u, = (u for u in r.functions(three, symbol) if u[1] == symbol)
        return u
    def callee(u, offset, token):
        ref, = [ref for f, ref, _ in u[3] if f["offset"] == offset]
        require(token in ref, ref)
        return named(ref)
    it = find(three, ITER, 123)
    value = callee(it, 66, ENTRY)
    guard = callee(it, 105, GUARD)
    outer_next = callee(it, 17, DRAIN)
    inner_next = callee(value, 167, DRAIN)
    inner_drop = callee(value, 198, INNER)
    rows = callee(value, 27, TREE)
    tree = find(three, TREE, 206)
    require(outer_next[1] != inner_next[1], "iterator alias")
    r.CODE = {a: ((u[1],), a == 0x246E590) for a, u in (
        (0x24398E0, value), (0x2443690, outer_next), (0x2447F90, inner_next),
        (0x24344C0, guard), (0x2428250, inner_drop), (0x246E590, rows))}
    xrefs = {}
    for caller, sites in ((0x2DD0070, {0x2DD0277: 0x2373100, 0x2DD0297: 0x247C020}),
                          (0x2373100, {0x237336E: 0x24817D0, 0x237338A: 0x24817D0,
                                       0x2373301: 0x24398E0, 0x23733F1: 0x24398E0})):
        insns = {i.address: i for i in t.disassemble(caller, t.body(caller))}
        for address, target in sites.items():
            ins = insns[address]
            require(ins.mnemonic == "call" and ins.operands[0].imm == target, hex(address))
            xrefs[hex(address)] = [hex(caller), ins.bytes.hex(), hex(target)]
    print("verified calls", xrefs)
    blob = bytearray()
    records, helpers = [], []
    def check(a, u, new=False):
        obj, sym, b, fields = u
        n = t.body(a)
        require(len(n) == len(b), sym)
        rel = [f for f, _, _ in fields]
        metrics = compare(b, n, rel)
        require(metrics["relocation_qualified"], hex(a))
        links = r.bind(t, plt, glob, a, n, obj, fields)
        r.mutations(t, a, b, n, rel)
        print(hex(a), len(b), "raw", metrics["raw_equal_bytes"], "outside RELA",
              metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"], "fields", len(rel))
        result = dict(start=a, end=a+len(b), symbol=sym, target_body_sha256=sha(n),
                      source_body_sha256=sha(b), source_length=len(b), comparison=metrics,
                      links=links, relocations=rel)
        if new:
            other, = (v for v in r.functions(repeat, sym) if v[1] == sym)
            require(other[1:] == u[1:], "non-deterministic")
            result.update(source_offset=len(blob), unwind=unwind(t, a, obj, sym))
            blob.extend(b)
            records.append(result)
        else:
            helpers.append(result)
    check(0x24817D0, it, True)
    check(0x24398E0, value, True)
    for a, u in ((0x24344C0, guard), (0x247C020, tree), (0x2428250, inner_drop)):
        check(a, u)
    # Match each two-CGU iterator by the compiler's specialization hash.
    for a, u in ((0x2443690, outer_next), (0x2447F90, inner_next)):
        short = u[1].split(".llvm.")[0]
        alt, = r.functions(two, short)
        check(a, alt)
    collect, = r.functions(three, COLLECT)
    require(len(collect[2]) != len(t.body(0x2373100)), "review collect")
    print("collect extent mismatch", len(collect[2]), "/", len(t.body(0x2373100)))
    # A different type size must not qualify, even with the same call roles.
    wrong = out / "dropvar.rs"
    wrong.write_text(src.read_text().replace("../RE-009-node115-abci-round-outcome-map",
                     base["BASE"].as_posix()).replace("marker: Option<u64>", "marker: u64"))
    rebuild(out / "wrong", 3, wrong)
    controls = []
    for _, sym, body, fields in r.functions(out / "wrong", ITER):
        if len(body) < 80:
            continue
        n = t.body(0x24817D0)
        result = compare(body, n, [f for f, _, _ in fields]) if len(body) == len(n) else None
        require(not result or not result["relocation_qualified"], "64-byte row accepted")
        controls.append(dict(symbol=sym, length=len(body), comparison=result))
    require(controls, "no control")
    print("64-byte value rejected", [c["length"] for c in controls])
    print("opcode and displacement mutations detected, two builds, CFI and LSDA verified")
    data = dict(target_sha256=sha(t.data), xrefs=xrefs, records=records, helpers=helpers,
                negative=controls, collect=dict(symbol=collect[1], length=len(collect[2]),
                source_sha256=sha(collect[2]), target_sha256=sha(t.body(0x2373100))))
    for name, payload in (("bodies.bin", bytes(blob)), ("compiled.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode())):
        path = HERE / name
        if write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name)
        print(name, sha(payload))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    with TemporaryDirectory(dir=r.ROOT / "work") as folder:
        audit(Path(folder), parser.parse_args().write)
