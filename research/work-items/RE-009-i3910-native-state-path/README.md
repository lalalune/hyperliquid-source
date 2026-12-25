# RE-009 #3910 · Native named-state startup from selection to root comparison

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `f38c59b0144e93ca2a9c3a81fa51678e0bbf7b21` with Storage
integration work. [PINNED.sha256](PINNED.sha256) binds all 27 consumed
repository inputs. Only static analysis of the authenticated file and prior
evidence was performed. No captured image was executed.

## Reproduce

Run from the repository root with Python 3.12 and Capstone 5.0.7.

```sh
p=research/work-items/RE-009-i3910-native-state-path
shasum -a 256 -c "$p/PINNED.sha256"
nice -n 17 python3 -B "$p/verify.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The recorded run used Python 3.12.14. The default command compares the
rederived [path.json](path.json) byte for byte. Only `--write` regenerates
that report. [offline.log](offline.log) records the ordinary check.

## Observations

All numbers below are virtual addresses or hexadecimal offsets unless a
decimal byte count is given. Roles such as worker, home, row, hub and
capture are interpretations from the linked packets.

* At `0x2ad9e93`, before the join, `0x25d3e50` takes future `+0x548` and
  the requested height `+0x460`. Its nested format strings include
  `/checkpoint` and `/`. The caller retains the result at stack `+0x50`.
  The join at `0x2ad9fcc` uses the same height, chain byte `+0x959` and
  32 digest bytes `+0x508..+0x528`. See
  [input sources](../RE-012-node115-startup-join-input-sources/) and
  [joined result provenance](../RE-012-node115-joined-state-provenance/).
* A distinct result path enters `0x5646a06` only on worker tag `0x44`.
  The decoded height at `+0x28` must match before `0x5646a27` calls
  `0x59ffa30`. A missing row branches at `0x5646a41` to the Option
  unwrap at `0x5646f7a`, Location `node/src/gossip_config.rs:439:81`.
  [Selector evidence](../RE-009-i3910-startup-selector/) verifies the
  3,467-byte placed selector and its normal-flow cuts.
* The accepted row's path is copied by `0x5646a97` or given pointer 1
  for length zero. The original height comes from `[rsp+0x98]`. Stores
  `0x5646b38..0x5646b5a` form a fresh four-word row at `rsp+0x140`,
  holding length, copied pointer, length and height. The six-word home
  at `rsp+0x80` is copied from the seventh argument. The call at
  `0x5646ba2` supplies the decoded pointer in RDI, row in RSI and home
  in RDX. [Row origin](../RE-009-node115-restore-mode1-row-source/)
  independently pins these fields.
* `0x3c13610` reshuffles the last two inputs to RDX and RCX for
  `0x3c13665 → 0x3c2e860`. The latter preserves them on the stack and
  reloads both for `0x3c2ec16 → 0x434b9f0`. The composer saves row and
  home in R13 and RBP. The only projected normal order follows below.

| Call | Data supplied or returned |
| --- | --- |
| `0x434bb32 → 0x38b3830` | Home in RSI. The output is `rsp+0xa0`. If the formatted directory exists, shard 2 uses Display slot `0x64e2078 → 0x1696db0` and the 8-byte `EvmState` string. The child directory probe can lead to removal and disposal of a returned error at `0x38b3966`. |
| `0x434bb4f → 0x44681e0` | RSI holds the same row, RDX points to `rsp+0xa0`, ECX is 1. The six-word result goes to `rsp+0xd0`. |
| `0x434bb5e → 0x38b3ad0` | RDI points to that result and ESI is zero. Tag 2 at stack `+0x88` is fold argument `+0x10`. It bypasses the tag-3 exit of `0x37befd0` and reaches `0x37bf00c → 0x4524660`. |
| `0x434bb73 → 0x38c2690` | Slot `0x64e9528`. RSI holds the returned hub, RDX is still the selected row and ECX is zero. The row's path words at `+8/+0x10` feed both load and save. |

### Mode one, hash load and publication

The live-copy source starts with the selected row path and tag 2. The
second copy reuses its pointer in R13 and length spilled at `rsp+0xd8`.
The typed marker test `0x4468494 → 0x1500d20` controls `0x44684b4`.
A positive test skips the second copy, marker write and sidecar copy.
Otherwise `0x44684dc` performs that copy, `0x446851e` attempts the marker
write, and only a positive `0x44685a6` test leads to the sidecar copy
`0x446860a`. All normal paths reach `0x446878f → 0x422f320` with the
address of the row height at `+0x18`. The detailed path assignments are
those of [restore height](../RE-009-node115-restore-height/) and
[mode dispatch](../RE-009-node115-restore-mode-dispatch/).

| Boundary | Ordinary or exceptional outcome |
| --- | --- |
| Directory creation, live copy, second copy, sidecar copy | Nonzero RAX takes the Result unwrap with `db/src/db_home.rs` Locations `286:44`, `291:88`, `302:106`, `310:34` respectively. |
| Hub directory helper `0x38b3b70` | Nonzero RAX takes the Result unwrap at `db/src/db_hub.rs:25:38`. |
| Typed marker and height writes | Nonzero results are disposed at `0x446852f` and `0x446879f`. Execution continues on normal destructor return. |
| `0x38c2749 → 0x422e730` | Load tag 1 clears all three option tags and disposes the returned error at `0x38c27a8`. The other arm sets all three tags to 1. |
| `0x38c292d → 0x38c2580` | Both arms visit all six table/aggregate calls for IDs `0x1a..0x1c`. Both save before returning the aggregate. A nonzero write result from `0x38c263b → 0x422f030` is disposed at `0x38c264b`. |

Each listed Result unwrap uses `0x1680c30`, the 43-byte Rust unwrap
message, the corresponding relocated Location and an ending `ud2`.
These five paths produce no normal error tag. The load and save both
format `/lt_hashes.json` using the selected row, including after a failed
load. The [admission packet](../RE-009-node115-restore-mode1-admission/)
covers the absence of a second marker gate at these call sites. This
ordering allows disk effects before the chain or digest comparison.

### Chain, capture and digest

After composition, `0x3c2f00a` copies the `0xba0`-byte head. The builder
allocates and copies `0x42c8` bytes, frees the `0x27a8`-byte input and
returns the built pointer. The [chain comparison](../RE-012-node115-startup-join-chain-compare/)
traces its byte at `+0xb9a`. The first instruction after the builder,
`0x5646ba8`, compares that byte against R15B. The mismatch branch
`0x5646bb7` goes directly to tag `0x43`, skipping capture and digest.

With matching chains, `0x5646bdb → 0x4e46090` gets the built pointer in
RSI, EDX 1 and output `rsp+0x80`. Returning paths go through either
`0x4e46129` or `0x4e461c9` to `0x4e34ce0`. The call at `0x5646bf0` via
`0x64e7820 → 0x41c5140` takes that output in RSI and writes to
`rsp+0x180`. The digest body tests the variant at `0x41c5192`.

* For variant 1 the writer at `0x41c51a5` must yield first word
  `0x8000000000000004` to take the hash path.
* The other arm checks the writer result at `0x41c5216` against 2.
  Equality forces the equal comparison at `0x41c522a`. Inequality
  forces unequal operands at `0x41c52c0`.
* A successful serialization reaches BLAKE3 update and finalize at
  `0x41c5387` and `0x41c539a`. A failed serialization reaches
  `0x41c5233`, conditionally releases the buffer, zeroes XMM0 and
  stores **both** 16-byte halves at `0x41c526f` and `0x41c5273`.
  Both arms return the output address. Only an actual serializer
  failure is supported by this fallback. Missing reconstruction inputs
  and unavailable fields are outside it.

The caller compares the returned 32 bytes including a possible all-zero
result. Two packed equality tests, AND, movemask and `cmp eax, 0xffff`
precede `0x5646cad`. No dedicated serializer-error tag intervenes.
[Root tree evidence](../RE-017-abci-root-tree-115/),
[ABCI BLAKE3](../RE-009-node115-abci-blake3-root/),
[the independent Rust probe](../RE-009-i3923-abci-root-digest/digest.rs)
and [its error destructor](../RE-009-i3923-abci-root-error-call/)
corroborate these roles.

### Six projected join outcomes

| Condition | Visible result and ownership |
| --- | --- |
| Returned worker unwind sentinel | Tag `0x42`. An OS-level join failure has a separate panic route. |
| Worker tag other than `0x44` | Forward the worker result. [Joined digest](../RE-012-node115-gossip-joined-digest/) identifies decoder failure `0x38` on this path. |
| Height unequal | Tag `0x3a`. Drop the decoded state at `0x5646b29` before selection can run. |
| Chain unequal | Tag `0x43` without capture. |
| Digest unequal | Tag `0x3c` with measured digest at `+1` and expected at `+0x21`. |
| Equal | Tag `0x44`. The built pointer goes at `+8`, original selected row at `+0x10` and auxiliary pointer at `+0x30`. |

Both post-build mismatches first reach `0x5646cee → 0x5642360` and
`0x5646cfd` to drop and free the built value. The join caller checks
`0x44` at `0x2ad9fd5`. On a normal non-success diagnostic path it uses
the **precomputed** directory at `0x2ada3d2`. If present, it attempts
removal at `0x2ada402`, disposing any returned error at `0x2ada412`
before reloading the original tag at `0x2ada414`. This path and the
selected row have separate origins. Their values can coincide. Nothing
here guarantees removal succeeds, undoes prior writes, or runs this
ordinary cleanup on panic.

## Method, controls and limits

[verify.py](verify.py) decodes complete FDE spans with the pinned ELF
and CFG reader. [sites.txt](sites.txt) records expected instruction
operands. [flow.txt](flow.txt) specifies register or stack definitions
reaching each use, with `sNN` denoting eight bytes from RSP plus hex NN.
Caller-saved registers are killed on calls. Nine separate stack intervals
are checked for explicit overlapping writes between producers and uses.
Indirect aliases and writes inside callees still require the stated
Rust calling-convention and output-buffer assumptions.

The report gives 50 distinct normal event sequences summed over 14
individual slices, not a count of complete executions. Calls may return
unless the reader recognizes the unwind resume. The restore and capture
mode branches, shard tag and two serializer sentinel tests are restricted
only where the recorded operands and reaching definitions force them.
Other branches are over-approximated. Start and end addresses are listed
per slice. Exception edges, panic unwinding, allocator failures and
environment-specific effects are outside the returning-path proof.

The checker replays the prior selector and chain derivations and checks
the recorded bytes of supporting packets. It rechecks saved Rust object
comparisons without rebuilding. Raw equality is 666/714 for the root and
189/209 for the destructor. Excluding only 13 and 5 recorded four-byte
relocation fields gives 662/662 and 189/189. Each target reference is
resolved separately, including GOT slots. No new placement, ownership
or byte-window credit is claimed.

The 29 new in-memory controls redirect 19 branches, 3 direct calls and
3 panic destinations and perturb 4 definitions. Each is decoded at its
original address and must fail its own semantic check independently of
the file digest and site list. The prior selector also replays its 51 NOP
and 3 branch controls. Archived corruption suites of other packets are
not rerun here. No Rust build, full root producer reconstruction, live
recovery, database durability, behavior parity or ELF identity follows
from this static packet.
