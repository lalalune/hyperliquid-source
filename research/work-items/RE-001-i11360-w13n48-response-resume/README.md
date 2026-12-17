# RE-001 / #11360 / #3929: response-send suspension and terminal ownership

Worker 48; transport / node-runtime. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`. New code and analysis: MIT.
Only this new packet changes. No acceptance gate or numerical coverage credit.

## Question and novelty

After the gossip response is serialized, does a suspended send preserve its
buffer, bypass serialization on resume, and release its resources exactly once
when the nested poll completes? This is unsigned, offline response framing.
The bounded target is the continuation at `0x5a610d0` in the enclosing
`0x5a60a50..0x5a61e38` FDE. It is not a newly recovered complete native function.

The existing `RE-012-node115-gossip-output-buffer` packet stops at the selected
successful encode handoff. `transport-poll-shells-115` reconstructs the gate
in isolation. This packet interprets their previously untested composition,
including the parent's resume dispatch and terminal buffer release. Focused
searches for `5a610d0`, `5a610d6`, `5a610dc`, `5a6114a` and `5a6117a` found no
prior Python/Rust/Markdown continuation tests on this snapshot. The registry
search and exact empty seed record are in `discovery.json`; no whole catalogue
is pinned. Previously covered range errors and greetings are excluded.

## Observations

All addresses are ELF VAs. `inputs.json` pins the full artifact, enclosing FDE
body hashes, selected code/table ranges, deallocation relocation and the three
Python source dependencies. `disassembly.txt` retains raw bytes and Capstone
instruction text. The end of the parent FDE is a boundary record, not a claim
that this replay covers the entire function.

* The table at `0x939558` sends state zero to `0x5a61052` (encode) and state
  three to `0x5a610bf` (poll directly). States one/two lead outside this replay.
* The encoding call at `0x5a61082` supplies output at object `+0xe60`.
  Its capacity/pointer/length triple remains there. The continuation copies
  pointer/length into the nested sender, initializes its state at `+0x1188`,
  and calls the real gate `0x5ab6ce0` at `0x5a610cb`.
* At `0x5a610d6`, exactly `rax == 1` means pending: `+0x11a0` becomes 3,
  and execution reaches the outer pending boundary `0x5a6127c`. No payload
  free or nested drop occurs on this path. The gate also remains in state 3.
* On ready, the real gate drops its inner object at parent `+0xea0`, stores
  gate state 1, and preserves the returned word. The parent's test at
  `0x5a6114a` therefore skips another nested drop. At `0x5a6115f` the parent
  tests capacity, not length. A nonzero capacity invokes slot `0x64df4a0`
  with `(pointer, capacity, 0)`; its RELATIVE relocation targets `0x635de30`.
  A zero capacity skips this call. The parent stores state 1 at `0x5a6117a`
  and reaches `0x5a6118b` with the returned word still in r14.

These are observations under the explicit helper contracts below. Inferred
names such as "send", "buffer" and "ready" use the existing caller attribution.
The next error/logging/outer-state branch is deliberately not interpreted.

## Independent comparison and controls

`model.rs` implements a safe, standard-library-only response-send state model.
It is compiled with rustc 1.95.0, edition 2021, checked overflow, opt-level 0
and 3. Both executables must produce identical output, then each poll is
compared against actual target instruction interpretation using `x86_115.py`.
No copied proprietary source, assembly candidate or invented Cargo graph.

81 sequences / 189 polls cover capacities 0, 1, 1024, 1025 and 4096; empty
and full synthetic buffers; zero, one and three suspensions; and returned
words 0, 0x12345678 and u64::MAX. In particular, allocated empty buffers
are freed, while zero-capacity buffers are not. The latter two returned words
are opaque synthetic error tokens, never dereferenced. Pending result words
are checked only for register preservation, not application meaning.

`results.json` records every case, endpoint, state, ordered event list and
visited instruction address. The comparison checks stack balance and buffer
triple preservation too. Seven instruction mutations in the new parent path
and one resume-table redirection must be detected. They change branch sense,
state values, pending comparison or table-register selection. They operate
in interpreter memory, not on the artifact. The resume-table control
specifically detects encoding the same response a second time.

Four helpers are explicit boundary hooks: serializer `0x58616b0` returns a
synthetic buffer triple; inner codec/I/O poll `0x5ab5be0` supplies Pending or
Ready plus an opaque result word; inner drop `0x5a59590` records its argument;
and the deallocator records its three arguments. The gate's own instructions
are interpreted, including its suspension and drop paths. Hooks poison volatile
registers through the shared interpreter. No socket, allocator, compressor,
crypto or captured executable runs. Port 4000 is synthetic gate input only.

## Replay and validation

From repository root, no required arguments:

```sh
python3 -B research/work-items/RE-001-i11360-w13n48-response-resume/replay.py
(cd research/work-items/RE-001-i11360-w13n48-response-resume && sha256sum -c MANIFEST.sha256)
```

`--record` explicitly regenerates only inputs.json and results.json; normal
replay validates saved records. Builds use temporary packet-local directories
and remove them. Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 and GNU binutils
2.42 were available; exact queried versions are in validation.log.

Checks: baseline `make -j2 doctor verify`; new replay; existing output-buffer
static verifier; `make reproduce`; `make catalogue-check`; two isolated replays;
manifest check; `git diff --check`. `make catalogue-check` failed because the
shared research/catalogue/byte-coverage.json is stale (catalogue.log). The
packet does not change catalogue inputs; no regeneration was attempted under
the packet-only constraint. All other listed checks passed. No unsharded
full tests, networking, captured-target execution or shared-source edits.
Doctor reported analysis ready, exact rebuild not ready and Ghidra unavailable.

The two-path check copies only replay.py, model.rs, inputs.json, results.json,
three pinned tools and a read-only-use hard link to the artifact into two
separate absolute paths under temporary packet directories. Each runs with its
isolated repository root as cwd. `relocation.log` preserves both results.
To reproduce it, run this from the repository root:

```sh
python3 -B - <<'PY'
import pathlib, tempfile, shutil, subprocess, os
p = pathlib.Path('research/work-items/RE-001-i11360-w13n48-response-resume').resolve()
for label in ('short-a-', 'longer-independent-b-'):
    with tempfile.TemporaryDirectory(prefix='.' + label, dir=p) as tmp:
        root = pathlib.Path(tmp)
        target = root / 'research/work-items' / p.name
        target.mkdir(parents=True)
        for name in ('replay.py', 'model.rs', 'inputs.json', 'results.json'):
            shutil.copy2(p / name, target / name)
        (root / 'tools').mkdir()
        for name in ('x86_115.py', 'elf_index.py', 'fde_extents.py'):
            shutil.copy2(pathlib.Path('tools') / name, root / 'tools' / name)
        (root / 'artifacts/node/115').mkdir(parents=True)
        os.link(pathlib.Path('artifacts/node/115/hl-node').resolve(), root / 'artifacts/node/115/hl-node')
        subprocess.run(['python3', '-B', str(target / 'replay.py')], cwd=root, check=True)
PY
```

## Negative findings and limits

The first harness run passed positive comparisons but rejected a mutation
whose replacement byte equalled its original. That control was corrected to
change the adjacent LEA ModRM byte; all eight controls then passed. A first
catalogue lookup used a nonexistent transport.json filename; shard discovery
resolved it without modifying anything. No controls were disabled.

This is partial semantic evidence. It does not recover the entire parent
native Rust function, prove a compiled-byte match, cover states one/two,
unwinding, terminal re-polls, invalid enum tags, the parent's abnormal
nested-state cleanup branch, or the outer receive/error handling. The real
inner poll's I/O and timeout semantics are outside the boundary. No ABI,
helper/data closure, interoperability or whole-node identity claim; no masks.
The next bounded question is the parent's ready-result classification after
`0x5a6118b`, including the remaining outer cleanup states.
