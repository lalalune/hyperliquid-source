#!/usr/bin/env python3
"""Project three target-validated RE-011 models onto logical vectors for Rust.

The merged packets RE-011-storage-warm-cold-115 (3,400 cases: loader 0x4e33680
and store 0x2977910), RE-011-storage-cache-load-115 (4,200 cases: loader
0x433bcf0 with its inline state read) and RE-011-sstore-gas-refund-115 (5,200
cases: handlers 0x2994990/0x2994490 with cost 0x299f910 and refund 0x299f680)
evaluated their deterministic case streams against node #115 machine code and
retained the real-code result columns in cases.tsv.

This script regenerates those exact streams with the merged tools, calls only
their pure-Python model functions (no instruction evaluator, no ELF access),
requires each regenerated case to reproduce its retained cases.tsv row
(inputs and evaluated result columns, including storage-table digests), and
writes logical vectors. It also composes the validated store model with the
validated handler model into complete-path vectors for family A.

Usage: python3 project_vectors.py [--out DIR] [--check]
"""
import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DEFAULT_OUT = ROOT / "src/node115-sstore-journaled/tests"
PACKETS = ROOT / "research/work-items"
M64 = (1 << 64) - 1


def load_tool(name):
    sys.path.insert(0, str(ROOT / "tools"))
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require(cond, label):
    if not cond:
        raise SystemExit("projection check failed: " + label)


def rows_of(packet):
    lines = (PACKETS / packet / "cases.tsv").read_text().splitlines()
    head = lines[0].split("\t")
    return [dict(zip(head, line.split("\t"))) for line in lines[1:]]


class Words:
    """Per-line dictionary: each distinct 256-bit word (little-endian limb value)
    is listed once in minimal hexadecimal and referenced by index."""

    def __init__(self):
        self.values, self.index = [], {}

    def ref(self, word):
        x = int.from_bytes(bytes(word), "little") if isinstance(word, (bytes, bytearray)) else word
        x &= (1 << 256) - 1
        if x not in self.index:
            self.index[x] = len(self.values)
            self.values.append(x)
        return str(self.index[x])

    def text(self):
        return ",".join(f"{x:x}" for x in self.values)


def sha12(value):
    return hashlib.sha256(repr(value).encode()).hexdigest()[:12]


def slot_text(w, p):
    if p is None:
        return "-"
    return f"{w.ref(p[0x20:0x40])}:{w.ref(p[0x40:0x60])}:{int.from_bytes(p[0x60:0x64], 'little')}:{p[0x64]}"


def find_slot(slots, key):
    hits = [p for p in slots if bytes(p[:32]) == bytes(key)]
    require(len(hits) <= 1, "duplicate storage key")
    return hits[0] if hits else None


def access_class(warm, addr, key):
    """n: address absent, e: address with empty set, o: key absent, k: key listed."""
    entries = [e for e in warm.slots.values() if e.addr == addr]
    require(len(entries) <= 1, "duplicate warm address")
    if not entries:
        return "n"
    inner = entries[0].inner
    keys = [bytes(k) for k in inner.slots.values()]
    if not keys:
        return "e"
    return "k" if bytes(key) in keys else "o"


def journal_text(w, appended, addr, key, tags):
    parts = []
    for e in appended:
        tag = e[0]
        require(tag in tags, f"unexpected journal tag {tag}")
        require(bytes(e[1:0x15]) == bytes(addr), "journal address")
        if tag == 2:
            parts.append("2")
            continue
        require(bytes(e[0x18:0x38]) == bytes(key), "journal key")
        parts.append("9" if tag == 9 else "8:" + w.ref(e[0x38:0x58]))
    return ",".join(parts) or "-"


# ---------------------------------------------------------------- family A: 0x2977910 / 0x4e33680
def project_family_a(T, effects):
    rows = rows_of("RE-011-storage-warm-cold-115")
    cases = T.all_cases()
    require(len(cases) == len(rows) == 3400, "family A case count")
    out = []
    for i, c in enumerate(cases):
        row = rows[i]
        want = T.model(c)
        require(row["family"] == c["family"] and int(row["case"]) == i and row["match"] == "yes", f"A row {i} id")
        tgt = next((a for a in c["accounts"] if a["addr"] == c["target"]), None)
        inp = (f"accts={len(c['accounts'])},slots={tgt['storage'].items if tgt else '-'},"
               f"status={tgt['status'] if tgt else '-':}," if tgt else f"accts={len(c['accounts'])},target=missing,")
        inp += f"warm={c['warm'].items},jlen={len(c['journal'])},jcap={c['jcap']},skip={int(c['skip'])}"
        require(row["input"] == inp, f"A row {i} input")
        st = want["storage"]
        # run_case keeps result bytes that differ from the 0x33 fill, plus bytes 0 and 0x60.
        seen = {}
        if want["out"] is not None:
            block = {k: want["out"].get(k, T.OUT_FILL) for k in range(0x61)}
            seen = {k: v for k, v in block.items() if v != T.OUT_FILL or k in (0, 0x60)}
        res = (f"ret={want['ret']},out={sha12(sorted(seen.items()))},"
               f"journal={len(want['journal'])}/{want['jcap']},status={want['status']},"
               f"storage={sha12(st) if st else '-'}")
        require(row["result"] == res, f"A row {i} evaluated result")
        addr, key = c["target"], c["key"]
        w = Words()
        before = find_slot(tgt["storage"].slots.values(), key) if tgt else None
        after = find_slot([p for _, p in st[6]], key) if st else None
        appended = want["journal"][len(c["journal"]):]
        reads = [e for e in want["events"] if e[0] == "db"]
        dbv = T.db_value(c["db"], addr, key)
        fn = "L" if c["fn"] == "sload" else "S"
        if fn == "L":
            res_text = str(want["ret"][0])
        else:
            o = want["out"]
            if o.get(0x60) == 2:
                require(o == {0: 0, 0x60: 2}, "failure block")
                res_text = "F"
            else:
                full = bytes(o.get(k, T.OUT_FILL) for k in range(0x61))
                res_text = f"{w.ref(full[0:32])}:{w.ref(full[32:64])}:{w.ref(full[64:96])}:{full[0x60]}"
                require(full[64:96] == bytes(c["new"]), "store echoes the new value")
        line = [fn, str(i), str(c["txid"]), str(int(c["skip"])), str(tgt["status"]) if tgt else "-",
                slot_text(w, before), access_class(c["warm"], addr, key) if tgt else "-",
                w.ref(c["new"]) if fn == "S" else "-", w.ref(dbv) if reads else "-", "|",
                res_text, slot_text(w, after), journal_text(w, appended, addr, key, (2, 8, 9)),
                str(want["status"]) if want["status"] is not None else "-", str(len(reads)), "|", w.text()]
        out.append(" ".join(line))
        effects[i] = (bytes(after) if after is not None else None, tuple(bytes(e) for e in appended),
                      want["status"], len(reads))
    return out


# ---------------------------------------------------------------- family B: 0x433bcf0 (inline state read)
def read_kind_account(tag):
    return "E" if tag == 2 else ("M" if tag == 0 else "F")


def read_kind_storage(tag):
    return "E" if tag == 2 else ("F" if tag & 1 else "M")


def project_family_b(L):
    rows = rows_of("RE-011-storage-cache-load-115")
    cases = L.all_cases()
    require(len(cases) == len(rows) == 4200, "family B case count")
    out = []
    for i, c in enumerate(cases):
        L.finish_case(c)
        row = rows[i]
        want = L.model(c)
        require(int(row["case"]) == i and row["match"] == "yes", f"B row {i} id")
        dl, where = want["ret"]
        res = (f"ret={dl}:{':'.join(str(x) for x in where)},journal={len(want['journal'])}/{want['jcap']},"
               f"storage={sha12(want['storage'])}")
        require(row["result"] == res, f"B row {i} evaluated result")
        evs = "".join("A" if e[0] == "account_db" else "S" for e in want["events"] if e[0] in ("account_db", "storage_db"))
        before = find_slot(c["storage"].slots.values(), c["key"])
        after = find_slot([p for _, p in want["storage"][6]], c["key"])
        a, r = c["acct_result"], c["storage_result"]
        sval = b"".join(x.to_bytes(8, "little") for x in r[1:5])
        w = Words()
        line = ["B", str(i), str(c["txid"]), str(int(c["skip_reg"] & 0xff != 0)), str(c["status"]),
                slot_text(w, before), access_class(c["warm"], c["addr"], c["key"]),
                read_kind_account(a[0]), read_kind_storage(r[0]),
                w.ref(sval) if read_kind_storage(r[0]) == "F" else "-", "|", str(dl), slot_text(w, after),
                journal_text(w, want["journal"][len(c["journal"]):], c["addr"], c["key"], (9,)), evs or "-",
                "|", w.text()]
        out.append(" ".join(line))
    return out


# ---------------------------------------------------------------- handlers 0x2994990 / 0x2994490
PARAMS = (0x98, 0xa0, 0xa8, 0xb0, 0xc0, 0xc8, 0xd0, 0x138, 0x140, 0x150)


def handler_outputs(G, want):
    kind, code = want["ret"]
    s = want["state"]
    if kind == "panic":
        head = "panic:" + code
    else:
        head = f"{code:02x}"
    ev = want["events"]
    call = str(ev[0][5]) if ev else "-"
    return [head, str(s["len"]), str(s["gas"]), str(s["reserve"]), str(s["reserved"]), str(s["refund"]), call]


def project_handlers(G):
    rows = rows_of("RE-011-sstore-gas-refund-115")
    cases = G.all_cases()
    require(len(cases) == len(rows) == 5200, "handler case count")
    out = []
    for i, c in enumerate(cases):
        row = rows[i]
        want = G.model(c)
        require(int(row["case"]) == i and row["match"] == "yes", f"H row {i} id")
        o, cur, new, tag = c["result"]
        p = c["params"]
        inp = (f"entry={c['entry']:#x},spec={c['spec']},static={c['static']},n={c['n']},gas={c['gas']:#x},host={c['host_flag']:#x},"
               f"orig={G.wtag(o)},cur={G.wtag(cur)},new={G.wtag(new)},tag={tag},"
               f"p98={p[0x98]:#x},pa0={p[0xa0]:#x},pa8={p[0xa8]:#x},pb0={p[0xb0]:#x},pc0={p[0xc0]:#x},"
               f"pc8={p[0xc8]:#x},pd0={p[0xd0]:#x},p138={p[0x138]:#x},p140={p[0x140]:#x},p150={p[0x150]:#x},"
               f"res={c['reserve']:#x},rsv={c['reserved']:#x},ref={c['refund']:#x}")
        require(row["input"] == inp, f"H row {i} input")
        ev = want["events"]
        call = f"{ev[0][1]:#x}:skip={ev[0][5]}" if ev else "-"
        require(row["store_call"] == call, f"H row {i} evaluated store call")
        if want["ret"][0] == "panic":
            res = "panic"
        else:
            s = want["state"]
            res = (f"ret={want['ret'][1]:#x},len={s['len']},gas={s['gas']:#x},res={s['reserve']:#x},"
                   f"rsv={s['reserved']:#x},ref={s['refund']:#x}")
        require(row["result"] == res, f"H row {i} evaluated result")
        n = c["n"]
        w = Words()
        key = w.ref(c["stack"][n - 1]) if n >= 2 else "-"
        value = w.ref(c["stack"][n - 2]) if n >= 2 else "-"
        line = (["H", str(i), "A" if c["entry"] == G.HANDLER else "B", str(c["spec"]), str(c["static"]), str(n), key,
                 value, w.ref(o), w.ref(cur), w.ref(new), str(tag)] + [str(p[k]) for k in PARAMS]
                + [str(c["gas"]), str(c["reserve"]), str(c["reserved"]), str(c["refund"]), str(int(c["host_flag"] != 0)),
                   "|"] + handler_outputs(G, want) + ["|", w.text()])
        out.append(" ".join(line))
    return out


# ---------------------------------------------------------------- composed family A path
def compose_family_a(T, G, effects):
    """Compose the validated store model (0x2977910 -> 0x4e33680) with the
    validated handler model (0x2994990) on every family-A store case."""
    s = T.Stream("re11-node115-sstore-journaled-compose")
    out = []
    for i, c in enumerate(T.all_cases()):
        if c["fn"] != "sstore":
            continue
        p = {off: s.below(30000) + 1 for off in PARAMS}
        if s.below(4) == 0:
            p[0x150] = 0
        if s.below(16) == 0:
            for off in s.pick([(0xa0, 0xd0), (0xa8, 0xd0), (0xb0,), (0x138,), (0x140,)]):
                p[off] = s.pick([M64, M64 - 1, 1 << 63, (1 << 63) - 1, 0])
        p[0xc0] = s.below(p[0x98]) + 1 if s.below(8) else p[0xc0]
        skip = int(c["skip"])
        if skip:
            spec = 7 + s.below(6)
            gas = p[0x98] + s.below(p[0xc8])
        elif s.below(2):
            spec = s.below(7)
            gas = p[0x98] + s.below(60000)
        else:
            spec = 7 + s.below(6)
            gas = p[0x98] + p[0xc8] + s.below(60000)
        early = s.below(12)
        static, n = 0, 2 + s.below(3)
        if early == 0:
            static = 1
        elif early == 1:
            n = s.below(2)
        elif early == 2:
            gas = s.below(p[0x98])
        elif early == 3 and spec > 5:
            gas = s.below(p[0xc0] + 1)
        stack = [int.from_bytes(s.take(32), "little") for _ in range(n)]
        if n >= 2:
            stack[n - 1] = int.from_bytes(c["key"], "little")
            stack[n - 2] = int.from_bytes(c["new"], "little")
        host_flag = s.pick([0, 1, 1])
        reserve = s.pick([0, p[0x150], max(0, p[0x150] - 1), s.below(60000), M64])
        reserved = s.pick([0, s.below(60000), (1 << 63) - 1, 1 << 63, M64])
        refund = s.pick([0, s.below(60000), (1 << 63) - 1, 1 << 63, M64 - s.below(40000)])
        gc = {"static": static, "n": n, "stack": stack, "spec": spec, "params": p, "gas": gas & M64,
              "entry": G.HANDLER, "result": (0, 0, 0, 0), "host_flag": host_flag, "reserve": reserve,
              "reserved": reserved & M64, "refund": refund & M64}
        first = G.model(gc)
        if first["events"]:
            ev = first["events"][0]
            require(ev[3] == c["key"].hex() and ev[4] == c["new"].hex() and ev[5] == skip, f"C {i} store call")
            store = T.model(c)
            o = store["out"]
            if o.get(0x60) == 2:
                gc["result"] = (0, 0, 0, 2)
            else:
                full = bytes(o.get(k, T.OUT_FILL) for k in range(0x61))
                gc["result"] = (int.from_bytes(full[0:32], "little"), int.from_bytes(full[32:64], "little"),
                                int.from_bytes(full[64:96], "little"), full[0x60])
            final = G.model(gc)
            st = store["storage"]
            after = find_slot([q for _, q in st[6]], c["key"]) if st else None
            mine = (bytes(after) if after is not None else None,
                    tuple(bytes(e) for e in store["journal"][len(c["journal"]):]),
                    store["status"], len([e for e in store["events"] if e[0] == "db"]))
            require(mine == effects[i], f"C {i} store effects equal the family-A vector")
            store_text = ["S"]
        else:
            final = first
            store_text = ["U"]
        line = (["C", str(i), str(spec), str(static), str(n), str(gas & M64)] + [str(p[k]) for k in PARAMS]
                + [str(reserve), str(reserved & M64), str(refund & M64), str(host_flag), "|"]
                + handler_outputs(G, final) + store_text)
        out.append(" ".join(line))
    return out


def build():
    """Return {file name: text} for the four vector files."""
    T = load_tool("re11_storage_warm115")
    L = load_tool("re11_storage_cache_load115")
    G = load_tool("re11_sstore_gas115")
    effects = {}
    family_a = project_family_a(T, effects)
    files = {
        "journaled-family-a.txt": ("# A fn case txid skip status slot access new db | result slot journal status reads | words",
                                   family_a),
        "journaled-family-b.txt": ("# B case txid skip status slot access account storage value | dl slot journal reads | words",
                                   project_family_b(L)),
        "journaled-handler.txt": ("# H case entry spec static n key value original present new tag p98 pa0 pa8 pb0 pc0 pc8 pd0 "
                                  "p138 p140 p150 gas reserve reserved refund host | status len gas reserve reserved refund skip"
                                  " | words", project_handlers(G)),
        "journaled-composed.txt": ("# C case spec static n gas p98 pa0 pa8 pb0 pc0 pc8 pd0 p138 p140 p150 reserve reserved refund "
                                   "host | status len gas reserve reserved refund skip store(S ran, U untouched)",
                                   compose_family_a(T, G, effects)),
    }
    return {name: header + "\n" + "\n".join(lines) + "\n" for name, (header, lines) in files.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true", help="compare with existing files instead of writing")
    args = parser.parse_args()
    summary = {}
    for name, text in build().items():
        path = args.out / name
        summary[name] = {"lines": text.count("\n") - 1, "sha256": hashlib.sha256(text.encode()).hexdigest()}
        if args.check:
            require(path.read_text() == text, f"{name} differs from regenerated vectors")
        else:
            path.write_text(text)
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
