# RE-008 #3928 — forced-epoch map ownership across the #115 staking call

Can arm 9 pass a wrapped ring or a recursive tree to the forced-epoch handler
without changing row order, aliasing the caller's storage or retaining cloned
nodes on early rejection?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e19bacc9b70d89f3363025e9c1c03c364461c88c. Independent MIT Rust and
Python, offline only. Only this packet changes.

## Issue and previous evidence

[lalalune #3928](https://github.com/lalalune/hyperliquid-source/issues/3928)
is valid in the supplied checklist and local main. The issue association is
also recorded in RE-010-node115-validator-unregister-source. Hosting metadata
was not queried. The staking identity gate remains false. The 550-window
snapshot is stale (PROGRESS shows 739), and RE-008-i3928-lifecycle-body-emulation,
RE-008-i3928-jailing-body-emulation and RE-008-i3928-reward-distribution-emulation
already address portions of its vector request. The function inventory leaves
ownership of 0x36c93c0 open. This packet follows the actual dispatch dependency
without assigning exclusive ownership.

[Bridge arm](../RE-011-i3917-bridge-force-epoch/README.md) supplied both clones
and the handler through hooks. [Force epoch](../RE-010-node115-force-epoch/README.md)
used detached contiguous rows and projected cloning. The new comparison runs
the arm, both clone implementations, handler preflight and disposal together
from ELF instructions interpreted by tools/x86_115.py. No captured program runs.
The preflight error codes themselves were known.

## Observations

* The overflow test after subtracting the first header word from zero
  at 0x2399063 distinguishes exactly 1<<63. The other path calls 0x24ea0d0
  at 0x239909c with RSI pointing at the original header and RDI at rsp+32.
  For capacity 8, head 7, length 5, the new deque has capacity 5, head 0
  and a fresh 520-byte buffer. Its fold enters 0x25150b0. Empty and
  single-row inputs also pass.
* With the sentinel and nonzero length, 0x239908d calls 0x245deb0 with
  RDI=rsp, RSI=root, RDX=height. The result occupies three words after
  the sentinel. Empty trees skip cloning and zero root and count. Height
  in that case is ignored. A nonempty null root branches to 0x239923c
  outside the tested paths.
* The recursive calls at 0x245dee6 and 0x245e00e cover the initial and
  subsequent children. For 35 rows the clone allocates a 1160-byte leaf,
  1256-byte parent, then two more leaves. The comparison walks fresh
  allocations exactly once, checks parent pointers at +352, child indices
  at +1152, count at +1154 and edges at +1160. Keys start at zero with
  stride 32 and values at +360 with stride 72. In-order traversal includes
  the two parent rows between full leaves.
* 0x23990f5 copies both trailing words. 0x2399113 calls via RELATIVE
  0x64e50e8 into 0x36c93c0 with RSI=exchange+0x3f08, EDX=3 from +0xb9a,
  RCX=rsp+32. The observer reads this owned request before handler prologue.
  Selected history key 5 is present. Epoch 6 below next 7 yields 0x9c
  (0x36c972e), while floor(u64::MAX/20) yields 0x154 and the epoch
  (0x36c9706). Both propagate through outer tag 15. The lower case
  reaches 0x392ffe0 for empty local set cleanup. Tree disposal enters
  0x3909890. On both exits all tracked allocations are released once
  and the sampled exchange, history and original payload storage are unchanged.

## Inference and limits

This connects existing sysroot comparisons for VecDeque clone
(RE-002-node115-sysroot-imports-link), BTreeMap clone
(RE-002-node115-thinlto-constant-references) and dying_next
(RE-002-node115-wave20-mono-link) to the request consumed by the handler
modeled in src/action-dispatch/src/force_epoch.rs. A 32-byte key and nine
u64 words explain both physical forms. The logical Rust comparison uses
standard collection clones, with reverse insertion for trees. It compares
all row bytes and error codes. No Rust type identity or compiler ABI stability
is implied. The allocation and release hooks track addresses and sizes
requested at allocation. memcpy is modeled, the one-time state at 0x64f01d8
is initialized to zero, and time/history are synthetic. Without that state
override the lower-epoch trial stopped at unmodeled 0x36ca4ea. An exploratory
stride mutation at 0x24ea17e reached unmodeled growth 0x231e050 and is
excluded from the two completed controls. No deeper trees, successful
publication, signature processing, allocator internals or unwind paths
are validated. No new compiled identity window, normalization, candidate
row or gate change.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU objdump 2.42,
rustc 1.95.0 (59807616e). From the repository root run the following.
The replay compiles model.rs with rustc +1.95.0 --edition=2021 -O into a
temporary directory under work and runs only this independent executable.

```sh
set -eo pipefail
p=research/work-items/RE-008-node115-i3928-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
```

Proof of change: 14 Rust comparisons passed across seven layouts and two
rejection paths. 1,013 distinct visited instruction starts checked against
Capstone decoding of 11 ELF FDEs. Both private instruction mutations change
the final word of at least one row while preserving error 0x154. The first
difference in each is byte 96. Returning the correct error alone therefore
cannot validate this transfer.

Runtime logs: [offline.log](offline.log) records ranges, edges, allocations,
row digest prefixes and mismatches. Initial make doctor reported Ghidra
unavailable. make verify authenticated #115 and stopped at the preexisting
tools/elf_index.py packet digest mismatch. Full checks and catalogue
integration remain centralized.
