# RE-009 / #3910 / How Storage reads the shared configuration

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis of the captured ELF. No captured executable ran.

**All 11 first-party accesses reach the same LazyLock.** Five paths
format a borrowed directory at `0x64f06c0 + 0x18`. Six routing paths
read a byte at `+0x48`. A separate dependency that stages publication
borrows the same directory through a third callback table. On an ordinary
read or parse error the selected byte enables three optional writer
branches for the direct callers observed here. A missing name can instead
cause a second directory lookup and a panic before any value is published.

## Replay

Use a repository root with `artifacts/node/115/hl-node`, the Storage
[integration inputs](../RE-009-i3910-storage-integration/README.md)
and Capstone 5.0.7. The recorded run used Python 3.12.14 and a working
tree based on `f38c59b0144e93ca2a9c3a81fa51678e0bbf7b21`.
[verify.py](verify.py) pins three repository parser hashes, the target
digest, sorted profile extents and the eleven complete selected cells rows.
It verifies all five generated products in memory and on disk. Run with
`--write` only to regenerate them.

```bash
set -eo pipefail
p=research/work-items/RE-009-i3910-config-force
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
nice -n 17 python3 -B "$p/verify.py" | cmp - "$p/offline.log"
```

[records.json](records.json) gives site PCs, operand offsets, stack slots,
initialization writes, callback copies, ordinary-flow witnesses, dynamic
relocations, FDE hashes and 44 checked exception call-site spans.
[instructions.tsv](instructions.tsv) retains the raw bytes and decoded
operands for 2,638 selected instructions across 58 FDEs. There is no
byte normalization or instruction mask. Addresses are linked virtual
addresses. Branch offsets in the verifier are relative to the FDE start.
[offline.log](offline.log) records the digest, site results, model counts,
negative controls and generated file hashes.

## Identification and initialization

Scanning all instructions in the 143 [profile](../RE-009-i3910-storage-integration/profiles.tsv)
extents bounded by actual FDEs gives 25,901 instructions in 116,420 bytes.
The scan finds the RIP-relative operands before comparison with
[cells.tsv](../RE-009-i3910-storage-integration/cells.tsv). Each of the
eleven instructions loads a pointer via `0x64e0918`. In `.rela.dyn` the
only RELATIVE addend into the 88-byte range is that GOT slot. The cell's
sole overlapping relocation targets `0x17785f0`. The unrelocated 88 bytes
also occur at `0x64fd958`. Its initializer `0x3d25c00` and the other
callback at `0x6476b20 + 32` provide real counterexamples to identifying
this cell by its file bytes or callback shape.

| Callers | Table in RCX | Dispatched at table + 32 | Shim at table + 24 |
| --- | --- | --- | --- |
| Five directory references | `0x6408970` | `0x1692b80` | `0x1692c30` |
| Six router references | `0x6411220` | `0x1774bf0` | `0x1774c80` |
| Staging dependency | `0x63fc070` | `0x15005d0` | `0x150be10` |

* Each caller preserves the cell pointer in RBX, R14 or R15. A zero
  dword at `0x64f0710` takes the ready path. Nonzero passes the guard
  address in RDI, `1` in ESI and two nested stack addresses in RDX.
  The success return jumps to the same field selection as the ready path.
  In the staging dependency the caller Location is at `0x63fc008`,
  before its table. All three callers' Location pairs resolve to
  `library/std/src/sync/once.rs` line 219, columns 20 and 49.
* At `0x5c87d50`, the low bits of state 3 permit acquisition with a
  compare-exchange to 1. States 1 or 5 take the wait and re-read path,
  with bit 4 recording waiters. `0x5c87e44` calls through `+0x20`.
  The closure consumes and clears the stack holder, checks the previous
  poison flag and invokes the cell's first word with its own result buffer.
  The five 16-byte copies transfer offsets 64, 48, 32, 16 and 0 into the
  cell. This overwrites the initializer pointer and stops at the guard.
  The success exchange at `0x5c87e4a` publishes 0.
* An escaping unwind at the dispatch has landing pad `0x5c87f3c`.
  The exchange at `0x5c87f44` sets 2. Both exchange paths test the waiter
  bit before wakeup. A later acquisition from 2 supplies a poison flag at
  `[rsi+4]`. The closure then calls `0x5c9d1a0` with the LazyLock poison
  diagnostic before any initializer call. This describes the checked
  instructions for the modeled states, assuming ordinary ABI behavior.

The initializer's eight result writes at `0x17786a3..0x17786ce`
cover bytes 0 through 72 exactly. The copies include seven bytes of
padding whose values are uncharacterized.

| Offset | Destination | Observed source and inferred role |
| --- | --- | --- |
| 0 | `0x64f06c0` | Stack `+24`, home String from `0x17782e0` |
| 24 | `0x64f06d8` | Stack `+0`, selected directory String from `0x17780c0`, called B below |
| 48 | `0x64f06f0` | R15, R12, R13, formatted `B/code` |
| 72 | `0x64f0708` | AL from `0x17783e0`, name byte |
| 80 | `0x64f0710` | Separate 32-bit Once state, initial value 3 |

### How B and the name are selected

1. The Unix helper at `0x5c9abb0` uses `HOME` and the `getenv` import.
   Absent or empty input reaches an account lookup using `sysconf`,
   `getuid` and `getpwuid_r`. A missing home sentinel or a text check
   result tagged 1 yields the empty triple `(0, 1, 0)`. A nonempty
   successful string is copied into fresh storage. A validation failure
   after selecting a nonempty home yields the empty triple directly.
2. `0x17780c0` prefers `home/cham` if the metadata tag differs from 2
   and `(mode & 0xf000) == 0x4000`. Otherwise it tries `home/hl`.
   A failed directory test there invokes creation with options
   `0x1ff` and `1`. Nonzero return takes the creation diagnostic at
   `0x1778270`. The initializer checks B again at `0x1778636` and issues
   the `cham_dir does not exist` diagnostic on failure, including when
   the selected directory ends in `/hl`. [directory.tsv](directory.tsv)
   enumerates 25 combinations of these branch outcomes. Four reach the
   creation diagnostic, fourteen reach the recheck diagnostic and seven
   reach the name reader. These are conditional control-flow cases.
   Empty home yields `/cham` or `/hl`. A trailing slash is preserved
   by the formatting operation.
3. `0x17783e0` formats `B/code/static_config`. On a normal return from
   the read-error cleanup or a nonzero parse tag, byte 33 is selected.
   On parse success the byte comes from `[rsp+9]`. The display table
   places `NvTestnet` at 33.
4. The missing-field path with marker 79 at the closing brace and the
   empty-array path call the fallback at `0x1777a3b` and `0x1777a21`
   respectively. `0x1773fd0` calls `0x1772fa0`, which **repeats** the
   home and directory selection at `0x1772faf` and `0x1772fca`.
   Its `B′/aws_name` argument can differ from the pending B if lookup
   conditions change. It does not borrow the pending configuration or
   perform the initializer's additional metadata recheck. A read error
   or parsed-name sentinel 79 reaches unwrap at `0x177408a` or
   `0x17740b1`. On unwind the visitor call sites have zero local pads.
   The outer parser, reader and initializer clean up through offsets
   `+0xec`, `+0x177` and `+0x12c` respectively. The initializer frees
   its code, selected and home buffers where allocated. Propagation
   through the closure reaches the Once poison path.

## Which values Storage borrows

`0x1692890` passes the selected String's pointer at `0x64f06e0` and
length at `0x64f06e8` to the formatter. The observed calls do not move
the capacity or free the global buffer. The first two compiler labels
in the integration rows say `GLOBAL_HOME`. The
[fixture](../RE-009-i3910-storage-reference-fixes/harness/base/src/static_config.rs)
models a String at offset 24 using a prefix and an environment lookup.
All eleven binary bindings agree with the selected `cham_dir` and
`aws_name` layout of [StaticConfig](../../../src/global-constants/src/static_config.rs).
The fixture's environment value cannot establish the runtime value of B.

| Consumer | Load PC | Use on ready or normal return |
| --- | --- | --- |
| `0x16928b0` | `0x16928be` | `B/hyperliquid_data/evm_db_hub_fast` |
| `0x16929b0` | `0x16929be` | `B/hyperliquid_data/evm_db_hub_slow` |
| `0x57c4420` | `0x57c4451` | Build the two-shard owner under the default path |
| `0x4e33ef0` | `0x4e33f41` | Directory setup before opening the two shards |
| `0x5a007c0` | `0x5a007f0` | Compare the default path with the Exchange and Rpc bundle strings |
| `0x57c5cf0` | `0x57c5ea4` | Name byte, direct kind 23 |
| `0x57c58d0` | `0x57c5a84` | Name byte, direct kind 21 |
| `0x57c6110` | `0x57c62c4` | Name byte, direct kind 22 |
| `0x3d4cbe0` | `0x3d4cd94` | Name byte, direct kind 26 |
| `0x3d4c7c0` | `0x3d4c974` | Name byte, direct kind 27 |
| `0x3d4d000` | `0x3d4d1b4` | Name byte, direct kind 28 |

The two EVM paths format `B/hyperliquid_data` first, free this
intermediate on normal return or second-format unwind and return
a new triple. Their Once calls have zero local landing pads.

The owner, hub and bundle guard test the first input word using
a subtraction from zero and `jno`. Only `0x8000000000000000`
overflows and enters the default configuration path. That path formats
`B/hyperliquid_data/db_hub`. A custom String bypasses the configuration
load and is printed through `0x1696d50` with one extra indirection
and no suffix. An independent earlier guard in the hub is outside
this claim. A directory setup error from `0x15020f0` reaches unwrap
at `0x4e341d4`. Either positive bundle test at `0x5a00902` or
`0x5a00988` enters the `db_home contains db_bundle in path` diagnostic.
The three Once landing pads test the empty output buffer. The owner
skips the absent String, the hub invokes its owner drop, and the
bundle guard leaves that ownership with its caller.

### One owner can yield seven observations

The `0x51cf360` caller has two ordinary-flow definitions of RBP
reaching the store at `0x51d0499`. Both `0x51cf728` and `0x51cfde6`
load the absent String sentinel. On the nonzero R14B branch, the owner
call at `0x51d04b1` receives this tag. It builds a map using the
formatted directory, copies the original home representation to the
start of its output and releases the temporary directory. The hub call
at `0x51d04c0` takes that output and therefore also uses B.

On successful setup the hub passes an iterator with start 0, end 2 and
little-endian bytes `00 01` through `0x5165970` and `0x5b77f30` to
`0x543e5b0`. Each iteration loads the same owner from `[rsp+16]` and
passes the indexed byte in EDX to `0x57c6530`. Its successful map
lookup preserves the incoming RSI and passes it as RDI to `0x5a007c0`
at `0x57c65df`. This yields two default guard reads. After normal
returns the RPC caller requests kind 23, then `0x5b57a00` requests
21 and 22. These are **seven conditional observations in six functions**.
They assume successful lookup, allocation, guard and router paths, the
usual callee-saved register contract, and a stable owner with no
intervening mutation. They do not imply seven initializations or show
which caller first initializes the process.

### The byte can affect three writers

[Names and predicate results](names.tsv) are recovered by following all
79 display arms at `0x1774e60` through the signed table at `0x481bd0`.
The six consumers use wrapping byte arithmetic and mask `0x41fe01`.
The writer path requires kind 21, 22 or 23 and a name outside
`{10, 19..26, 32}`. All 65,536 byte pairs were checked against this
description. The 738 positive pairs include values outside the recovered
display domain and are arithmetic controls only.

A sweep for `E8` and `E9` targeting the eleven entries, restricted to
actual instruction boundaries inside decoded `.text` FDEs, gives 19
direct references. Each router has one direct caller with one reaching
ESI constant. For those six kinds crossed with the 79 known names,
207 cases enter the `dhs/` formatting branch leading to `0x1546700`
and `0x1546000` on success. The other 267 select the absent tag for
the route's output field at offset 72. The output and shared name
occupy different objects. For kinds 26, 27 and 28 the read still occurs
on the checked lookup path, even though the result cannot enable a
writer. Ordinary error byte 33 enables kinds 21, 22 and 23.

A force unwind in each router reaches its `+0x3c2` pad. The two
groups use different cleanup FDEs, `0x3d545e0` and `0x57d79d0`.
Both release the local buffer where allocated, decrement the shared
count and transfer to `0x1697b60` if it reaches zero. Conditional
additional drops are recorded per router. Grouping all six under one
cleanup address would lose a real target distinction.

## Publication dependency outside the eleven

The restore marker and height paths at `0x446851e` and `0x446878f`
can reach `0x15024a0` through `0x1505a50` and `0x422f320` respectively.
A marker early return or directory setup failure can bypass the write.
The writer calls the staging helper at `0x150252e` with the fragment
`fu_write_string_to_file_tmp/{name}`. Shell capture at `0x153604c`
uses `shell_rs_out/{name}`. Both get the name from `0x1501360`.

`0x1502f90` loads the same GOT pointer at `0x1502fcf` and joins the
ready path at `0x1502fe2` after its optional force at `0x15032c9`.
Its `0x14fcb40` formatter reads the same two words as `0x1692890`.
The primary string is `B/tmp/{fragment}`. A setup error formats
`/tmp/` followed by the **entire primary string**. An absolute B
thus preserves a double slash at this boundary. A successful fallback
returns that new triple at `0x1503261` and releases the primary.
If setup fails twice and the error drops return normally, the helper
disposes of the fallback and **returns the original primary** at
`0x150323b`. A later write can still fail.

This dependency's force has no local landing pad. A force unwind
leaves the writer via `+0x1ed`, which frees its fragment when allocated
and resumes. The shell's corresponding pad is `+0x593`. This trace
connects the previously separate
[publication](../RE-009-node115-restore-publication-staging/README.md)
and [database writer](../RE-009-i3910-db-publish/README.md) evidence
to the initialized directory.

## Controls and limits

[controls.tsv](controls.tsv) records all 100 rejected changes. Each
changes an operand in a private decoded instruction or replaces a slot
in the verifier's relocation view after digest verification. Examples
include switching to the same-image static, dispatching a shim, breaking
each stack chain, overlapping a 16-byte store, substituting the home
String, changing a fallback or poison branch, dropping a reaching
definition, changing a shard index or kind and replacing the staging
fallback input. These checks exercise the verifier. They leave the ELF
and repository inputs untouched.

This analysis extends the earlier
[configuration path](../RE-015-static-config-path-115/README.md),
[force instances](../RE-015-node115-static-config-force-instances/README.md),
[Once dispatch](../RE-002-node115-constants-once-dispatch/README.md),
[poison handling](../RE-002-node115-constants-poison-unwind/README.md)
and [route state](../RE-009-i3910-route-state/README.md) work. It checks
the cited branches, operand definitions, literals, bindings and LSDA
spans on the target. Source roles and types are interpretations of
those observations. Ordinary-flow reaching definitions start from
entry-reachable instructions, ignoring orphan alignment padding and
exception-only entries. The direct-call sweep excludes indirect calls,
other transfer encodings and code lacking decoded FDE boundaries.

Remaining gaps include the exhaustive parser language, all nonlocal
effects of called helpers, dynamic cleanup tables, concurrent
interleavings, aborts during cleanup and the actual environment,
configuration contents, I/O results and persistence of a running node.
No new compiler comparison or registry range is claimed. The shared
mutable storage, whole-component identity and whole-node acceptance
gates remain open.
