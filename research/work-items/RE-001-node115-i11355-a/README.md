# RE-001 #11355 | Three optional stream cleanup copies

Can the independently compiled Rust drop glue registered at 0x4f34f60 account
for three free FDEs including their site-specific writer cleanup calls?

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Search revision bf0aa906413e5f939677e90712503e713629347f. Replay base
45bdeafe4ff102700e1fd6186ba8396f6b380345 after bridge sync. No intervening
registry, original copy packet or RPC store constructor changes.

## Evidence

- Change types: non-ui
- Proof of change: The existing RE-001-node115-exact-copy-registration packet identifies #11355. Its live strict shard had 1,467 xcopy rows. Search found 1,470 strict (681,158 bytes), 1,817 differing (1,068,235 bytes), six rejected (4,544 bytes) over 125,001 non-copy windows and 10,322 free FDEs of at least 12 bytes. Subtracting all registered #115 starts left the three strict rows below. Replay checks full interval conflicts. The supplied remaining-work criterion is valid. Issue status on the host was not queried.
- Test results: make doctor ran, make verify stopped at the existing tools/elf_index.py packet digest mismatch. Offline constructor rebuild and local replay passed. Centralized full checks pending.
- Runtime logs: [Filtered rebuild](build.log) and [offline comparisons and mutations](offline.log). No captured execution.

| Complete FDE (exclusive end) | Raw Rust bytes equal | After placement |
|---|---:|---:|
| 0x16e71a0..0x16e7311 | 286 | 369 |
| 0x475ccd0..0x475ce41 | 286 | 369 |
| 0x4763890..0x4763a01 | 287 | 369 |

RE-008-i3926-rpc-store-constructor already built the twin. RE-012-node115-lz4-timing/window-release
also reported 0x4763890. New here are three unregistered strict pairings to
that single RPC build, exhaustive changed-edge comparisons and candidate rows.
The foundation/rust-core allocation follows the twin's dependency rule.
Optional stream cleanup is inferred from the build. Concrete caller types,
unwind metadata equivalence, differing copies and whole-node equivalence remain open.

Each pair agrees on 285 unmasked bytes. The only masks are 21 four-byte
PC-relative call/jump operands (kinds 4 and 9, addend -4). Eighteen
destinations coincide. Offsets 89, 293 and 345 bind local helpers.
Beyond the packet's depth-six check, replay follows all nonidentical
edges through 442, 206, 103 and 79 byte FDEs, matching full decoded shapes,
24-byte relocated records and their complete 33-byte strings. Each in-memory
single-bit mutation at entry, field 89 or the final string byte must fail.
place.rs recomputes displacements from twin destinations and explicit local
bindings. Placement is a consistency check using observed addresses.
[candidates.json](candidates.json) retains unplaced source bytes by reference
(859/1,107 raw) and points to [evidence.json](evidence.json) for masks.
Coordinator must pin evidence and integrate separately. No gate changes.

## Replay from root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU objdump 2.42,
rustc +1.95.0 (59807616e). The focused replay uses the checked-in Rust build.

```sh
set -eu
d=research/work-items/RE-001-node115-i11355-a
mkdir -p work/i11355a
export TMPDIR="$PWD/work/i11355a" CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/replay.py" >work/i11355a/check.log
cmp "$d/offline.log" work/i11355a/check.log
```

Full source rebuild and discovery commands used independently of focused replay

```sh
CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true TMPDIR="$PWD/work/i11355a" python3 -B -u research/work-items/RE-008-i3926-rpc-store-constructor/verify.py >work/i11355a/build.log 2>&1
p=research/work-items/RE-001-node115-exact-copy-registration
python3 -B "$p/search.py" --search
PYTHONPATH="$p" python3 -B - <<'PY'
import search as s
import json
taken = {w["start"] for w in s.load_registry(s.ROOT)["windows"] if w["target"] == "node115"}
for r in json.loads(s.CANDIDATES.read_text())["strict"]:
    if r["start"] not in taken:
        print(hex(r["start"]), r["twin"])
PY
```
