# RE-004 #3913 · Which worker jobs implement the fee scale search?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8fd44d014f76edd6837c2516e6567d6e6cf8753d. All addresses are ELF VAs.
Fifteen selected dependency windows. No acceptance change.

## Evidence

The [scale search](../RE-004-fees-scale-search/) and
[worker dispatch](../RE-002-rayon-worker-captures/) stop at three in_worker
specializations. Each dispatch has a local join and an alternate path
through a job carrying the join closure. The right child can execute
inline or be published by address for a worker. These are the complete
functions identified by the linked call graph and by rustc symbols.

| Split | Dispatch, excluded | Local join | Injected join | Inline | Queued |
|---|---|---|---|---|---|
| Six scales | 0x3b91f30 | 0x3b85a40 | 0x35c79b0 | 0x35c4920 | 0x371f0f0 |
| Quantity range | 0x3b91980 | 0x3b88a60 | 0x35cac10 | 0x35c6260 | 0x371fb10 |
| Maximum endpoint | 0x3b917f0 | 0x3b87660 | 0x35c96c0 | 0x35c4eb0 | 0x3717ec0 |

Both joins in each row reference the same right-child callback by PC32
and the same inline operation by PLT32. The outer jobs descend to
0x3ebec70. The quantity jobs descend to 0x3ebfdb0. The endpoint joins
enter that same splitter on their left side and call 0x3876290 on the
singleton side through either right-child body. The maximum branch
is a property of the generic iterator. The observed 10,000,000 end is
below that boundary.

The inner range has a 200-byte capture. The cold path from 0x3b91980
calls LocalKey::with at 0x3f143a0. Its PC32 field at +89 points to
0x371c310. The cross-registry path at 0x3b90170 forms 0x3717010
at 0x3b901e3. Both callbacks call 0x35cac10, matching the earlier
[job result analysis](../RE-004-i3913-fees-ownership-job-result/).
The previous [local consumer model](../RE-004-i3913-fees-ownership-local-consume/)
had a different extent. The [bridge jobs probe](../RE-002-node115-rayon-bridge-jobs/)
left 0x35c6260 and the two nested callbacks open. All three now place
from the fee traversal itself.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, GNU nm,
Python 3.12, pyelftools 0.33 and Capstone 5.0.7. No captured execution.
The existing independent search probe supplies the generic context and
unresolved classifier. The bridge jobs lock provides Rayon 1.10.0,
rayon-core 1.12.1 and crossbeam-deque 0.8.5. The risk deficit lock
provides jemalloc and the 0.8.8 control. See build.sh for exact flags,
build.log for the toolchain and input hashes.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-scale-jobs
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use census.py --write after building to regenerate both comparison files.
offline.log gives each exclusive extent, FDE, raw count, field count,
LSDA length and direct E8 caller scan. census.json records the instructions,
ELF bindings, source symbols, dynamic location evidence and unwind programs.
bodies.bin contains unplaced STT_FUNC bytes in record order.

## Comparison and limits

Two 32-unit ThinLTO builds at import limit 200 agree. All 15 full FDEs
have unique shapes in .text. Zero raw-equal functions, 11,859/13,064
equal bytes and 15 relocation-qualified functions. Fourteen rayon-core
windows and one rust-std specialization. The six local and injected join
bodies have distinct code, including distinct lengths. The three dispatches
are already registered. Nine more cleanup destinations place from four
compiled shapes. They are uncredited, with their unwind still open.

For 311 actual RELA fields the proposed binding is S + A - P for PC32,
PLT32 and GOTPCREL, or FS displacement -1120 plus addend 0 or 8 for
TPOFF32. The two worker-state GOTTPOFF loads relax to MOV RAX,-1160.
No other masking. The queued children save RAX and RDX in R15 and R14
between the panic-count decrement and flag clear. The generic optional
TLS pattern checker lacks this two-save form. For these six kind-23
fields the packet checks both complete instruction sequences itself,
records the signed base in symbol_va and submits only the four-byte
relocation fields to the generic comparison. The full placement rejects
104,512 bit changes, 311 shifted destinations and 30 changed extents.

CFI and LSDA bytes agree for each function, with CIE personality through
0x64efa28. Both literals agree. All twelve source locations match by
file suffix, line and column, with differing path prefixes and lengths.
The 0.8.8 control produces the same code but changes two deque.rs
positions. Reducing the import limit to 40 changes at least five lengths.

These are target-derived placement hypotheses. No complete linked ELF,
full data equivalence, allocator or scheduling equivalence, source type
identity or component denominator follows. Next compare the remaining
injected callbacks at 0x371bd20, 0x371df20, 0x371b460 and 0x37210e0.
The inner splitter and numerical classifier still need independent matches.
