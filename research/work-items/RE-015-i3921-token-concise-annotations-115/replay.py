#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: what node #115 answers for tokenConciseAnnotations, from the index to the body.

Static reading of the pinned ELF plus the shared offline interpreter tools/x86_115.py; the target
is never executed. The state, machine and served functions are those of
RE-015-i3921-token-annotation-115/replay.py (imported). Two parts:

1. The reader 0x2cfa3f0 (called by the request closure 0x2a5b250 at 0x2a5b352 and 0x2a5b470 with
   the exchange [state+0xb00]) runs from #115 bytes with everything it reaches: the collector
   0x2381930, the iterator 0x294cb00 (token class 0x3c07600 via GOT 0x64e4ec8, token rows at
   exchange +0xb0/+0xb8, concise copy 0x2f05140 via GOT 0x64e4dd8), the sorts, the reduction
   0x231a970 and the deque builder 0x24d64b0. The token index at exchange +0x2f8 is a VecDeque
   of 24-byte entries (16-byte key, token).
2. Its 0x20-byte result is handed, as the service hands it (reply tag 0x31 at 0x29748cd), to the
   reply selector 0x2f00c30, run from #115 bytes: status and body bytes.

Writes observations.txt (stdout) and vectors.tsv.
"""
import importlib.util
import pathlib
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "token_annotation_115", ROOT / "research/work-items/RE-015-i3921-token-annotation-115/replay.py")
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)
R, P = T.R, T.P

cs = Cs(CS_ARCH_X86, CS_MODE_64)
H = X.HEAP_BASE
READER = 0x2CFA3F0
INDEX = H + 0xB000                                       # index ring buffer
ROUT = H + 0xA800                                        # reader output (0x20 bytes)
IDX = 0x2F8                                              # exchange +0x2f8: cap, ptr, head, len
REPLY_TAG = 0x31                                         # selector index 47 + 2
BOUNDS_SLOT, FAKE_BOUNDS = 0x64DF830, 0xFEED5000           # core::option::unwrap_failed
LARGE_SORT = 0x4F3BAA0                                   # via GOT 0x64e7fb8


class BoundsPanic(Exception):
    pass
# Index cases: (state name of replay.py, ring capacity, head, tokens in index order).
CASES = [
    ("plain", 6, 0, [0, 1, 2, 3, 4]),
    ("plain", 6, 0, [3, 1, 0, 2]),
    ("plain", 5, 3, [2, 0, 3, 1, 4]),                    # ring wraps
    ("plain", 8, 0, [3, 3, 1, 0, 1, 2]),                 # duplicate tokens
    ("plain", 4, 0, [4, 4]),                             # no annotation
    ("plain", 4, 0, [0, 9, 1]),                          # token past the rows: bounds panic
    ("plain", 0, 0, []),
    ("excluded leaf {1,3}", 6, 0, [0, 1, 2, 3, 4]),
    ("excluded height 1 {0,2,3}", 6, 2, [3, 2, 1, 0]),
    ("token 2 -> outcome 7, outcome 7 present", 6, 0, [0, 1, 2, 3]),
    ("token 2 -> outcome 7, no outcomes", 6, 0, [2, 3]),
    ("plain, 64 rows", 64, 0, list(range(63, -1, -1))),   # 64 rows: VecDeque; large sort (> 20)
    ("plain, 65 rows", 70, 5, list(range(64, -1, -1))),   # 65 rows: BTreeMap
    ("plain, 66 rows", 70, 0, list(range(65, -1, -1)) + [7, 7]),  # 68 entries, 66 rows: BTreeMap
]


def require(ok, label):
    if not ok:
        raise SystemExit(f"FAILED: {label}")


def wide(n):
    """n token rows, annotated with replay.py's four annotations in turn."""
    return n, {t: T.ANNOTATIONS[t % 4] for t in range(n)}


def run_case(img, case, patches=None):
    st, cap, head, tokens = case
    saved = T.COUNT, T.ANNOTATIONS
    if st.startswith("plain, "):
        T.COUNT, T.ANNOTATIONS = wide(int(st.split()[1]))
        st = "plain"
    try:
        return run_rows(img, st, cap, head, tokens, patches)
    finally:
        T.COUNT, T.ANNOTATIONS = saved


def run_rows(img, st, cap, head, tokens, patches):
    run = T.Run(img, patches)
    run.m.step_limit = 20_000_000
    run.setup(T.STATES[st])
    mem = run.m.memory
    mem.put_bytes(T.EXCH + 0x300, b"\0" * 0x100)
    mem.put_bytes(INDEX, b"\0" * (24 * max(cap, 1)))
    for k, tok in enumerate(tokens):
        slot = INDEX + 24 * ((head + k) % cap)
        mem.put_bytes(slot, struct.pack("<3Q", 0x1000 + k, 0x2000 + tok, tok))
    for k, v in enumerate((cap, INDEX if cap else 8, head, len(tokens))):
        mem.write(T.EXCH + IDX + 8 * k, 8, v)
    run.state_blocks = dict(run.heap.live)
    mem.put_bytes(ROUT, b"\0" * 0x20)
    panics = []

    def bounds(m):
        panics.append(m.regs[X.RDI])
        raise BoundsPanic(f"unwrap_failed (GOT {BOUNDS_SLOT:#x}), location {m.regs[X.RDI]:#x}")
    mem.statics[BOUNDS_SLOT] = FAKE_BOUNDS
    run.m.slots[FAKE_BOUNDS] = bounds
    try:
        run.m.run(READER, {X.RDI: ROUT, X.RSI: T.EXCH})
    except BoundsPanic as err:
        require(panics == [0x64768D8], "location l1/src/spot_meta.rs")
        return str(err), "-", "-", {}
    store = [run.read(ROUT + 8 * k) for k in range(4)]
    tree = store[0] == T.I64_MIN
    big = sum(1 for t in tokens if T.model(st, t) == "Some")    # collected rows, before merging
    require((LARGE_SORT in run.m.seen) == (big > 20), f"large sort 0x4f3baa0 exactly above 20 rows ({big})")
    rows = len(set(tokens) & {t for t in range(T.COUNT) if t in T.ANNOTATIONS}) if st == "plain" else None
    if rows is not None:
        require(tree == (rows > 64), f"tree store exactly above 64 rows ({rows})")
    require(all(a in run.heap.live for a in run.state_blocks), "state blocks untouched")
    mem.put_bytes(R.REPLY, b"\0" * 0x100)
    mem.write(R.REPLY, 8, REPLY_TAG)
    for k, v in enumerate(store):
        mem.write(R.REPLY + 8 + 8 * k, 8, v)
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    rax = run.m.run(R.SELECTOR, {X.RDI: R.OUT, X.RSI: R.REPLY})
    require(rax == R.OUT, "selector return")
    new = {a: s for a, s in run.heap.live.items() if a not in run.state_blocks}
    rd = lambda o: run.read(R.OUT + o)  # noqa: E731
    body_ptr = rd(R.BODY_PTR)
    status = run.read(R.OUT + R.STATUS, 2)
    body = mem.bytes_at(body_ptr, rd(R.BODY_LEN)).decode()
    return f"{store[3]}{' (BTreeMap)' if tree else ''}", status, body, new


def model_rows(case):
    st, _cap, _head, tokens = case
    if st.startswith("plain, "):
        return sorted(set(tokens))
    return sorted({t for t in tokens if T.model(st, t) == "Some"})


CONCISE = {  # the concise writer's view of replay.py's annotations: category, displayName, keywords
    0: '{"category":"Stablecoin","displayName":"USDC","keywords":["usd","stable"]}',
    1: '{"category":""}',
    2: '{"category":"x","displayName":""}',
    3: '{"category":"AI","keywords":["k1"]}',
}


def model_body(rows):
    return "[" + ",".join(f"[{t},{CONCISE[t % 4]}]" for t in rows) + "]"


def vectors(img, patches=None):
    out = []
    for case in CASES:
        rows, status, body, _new = run_case(img, case, patches)
        out.append((case, rows, status, body))
    return out


CONTROLS = [
    ("iterator class test jne -> je", {0x294CB9A: 0x74}),
    ("iterator absent-annotation je -> jne", {0x294CBC3: 0x75}),
    ("reader sort threshold 2 -> 0x7f", {0x2CFA4FF: 0x7F}),
    ("reader deque/tree threshold 0x40 -> 0", {0x2CFA522: 0x00}),
]


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}"]
    rel = img.relative()
    for slot, target in [(0x64E4EC8, T.CLASS), (0x64E4DD8, 0x2F05140)]:
        require(rel.get(slot) == target, f"GOT {slot:#x}")
        lines.append(f"GOT {slot:#x} -> {target:#x}")
    vec = vectors(img)
    tsv = ["state\tindex\trows\tstatus\tbody"]
    for case, rows, status, body in vec:
        st, cap, head, tokens = case
        want = model_rows(case)
        if not st.startswith("plain, ") and any(t >= T.COUNT for t in tokens):
            require(str(rows).startswith("unwrap_failed"), f"{case}: {rows}")
        else:
            require(rows.split()[0] == str(len(want)), f"{case}: {rows} rows, model {want}")
            require(body == model_body(want), f"{case}: body {body}")
        idx = ",".join(map(str, tokens))
        lines.append(f"{st:40} index [{idx}] cap {cap} head {head} -> {rows} rows; reply {status} {body}")
        tsv.append(f"{st}\t{idx}\t{rows}\t{status}\t{body}")
    (HERE / "vectors.tsv").write_text("\n".join(tsv) + "\n", encoding="utf-8")
    lines.append("# mutation controls")
    for label, patches in CONTROLS:
        try:
            changed = vectors(img, patches) != vec
            how = "vectors differ" if changed else "UNCHANGED"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError, X.Panicked, P.PanicCalled) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
