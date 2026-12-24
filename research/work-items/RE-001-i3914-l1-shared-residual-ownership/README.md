# RE-001 #3914: who owns the uncompared functions around l1-shared?

- Component: l1-shared. Issue: #3914.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: the anchors are observations; every owner is an inference from them. No gate, window or
  `total_function_windows` change.

## Question

The [mapped inventory](../RE-010-node115-l1-shared-mapped-inventory/README.md) and the work allocation for this
module together hold 153 functions without a comparison window (327,978 bytes). The allocation follows address
proximity, and the inventory includes cited and bracketed functions, so neither says who owns them.

## Result

[verdicts.tsv](verdicts.tsv) gives each function an owner, the grade of evidence and the anchors that
[verify.py](verify.py) recomputes from the binary.

| Owner | Functions | Bytes | Grades |
| --- | ---: | ---: | --- |
| l1-shared | 91 | 133,679 | field-names 4, file-bracket 15, named-string 7, own-location 10, prior-packet 10, same-code-copy 5, sole-caller-in-file 1, sole-caller-owned 29, tracker-run 9, value-constants 1 |
| exchange | 7 | 85,553 | callee-location 1, field-names 2, inlined-callees 1, own-location 3 |
| assets | 12 | 11,549 | named-string 6, own-location 6 |
| staking | 4 | 1,871 | field-names 4 |
| foundation | 2 | 1,411 | own-location 2 |
| evm | 3 | 48 | prior-packet 3 |
| risk | 1 | 1,276 | own-location 1 |
| abci | 1 | 2,239 | own-location 1 |
| node-runtime | 5 | 2,223 | named-string 5 |
| dependency | 25 | 25,557 | library-callees 3, library-location 21, library-strings 1 |
| fees | 1 | 221 | named-string 1 |
| orderbook | 1 | 253 | named-string 1 |
| unresolved | 43 | 81,492 | caller-only 1, field-names 3, inlined-location 8, none 31 |

`none` means this packet found nothing to go on. It does not mean the function belongs elsewhere.

### Sixteen functions belong here, not to EVM

Issue #3914 asks to move `0x38d3490` to `0x38d7ba0` to EVM because their only caller, `0x38bf120`, decodes EVM
events. Callers are weak evidence, and here they mislead:

- `0x38d3310` is called by `0x4345480` with the 17-byte string `utils::abi_decode` as its last argument.
- All sixteen make the same three calls on their panic path: `__rust_panic_cleanup`, `0x1560a40` and
  `0x452a890`, which turns a panic payload into a string (`&str`, then `String`, then `Box<dyn Any>`).
- They fill the gap between `0x38d3100` (`utils.rs:19`) and `0x38d7f20` (`utils.rs:121`).

Read as source, this is one generic in `l1/src/utils.rs`: run the Solidity decoder for type `T` under
`catch_unwind` and return `None` on a decode error or a panic. The sixteen are its instances. `0x38d3310` never
reads the string; what it is for is not established.

### The tracker pruning bodies belong here, not to ABCI

The issue also asks to move `0x5373e40`, `0x5374b70`, `0x5376540` and `0x5376f80` to ABCI. They sit in one run with
`0x53758a0` (called from `bridge2.rs`) and `0x5375fa0` (called from exchange), between a vote quorum test used by
the tracker and the tracker's `add` at `raw_signature_tracker.rs:231`. Three client modules using neighbouring
bodies fits a shared generic better than three owners. Five functions near `0x28aa370` are the same code in
another unit. This is the weakest accepted grade (`tracker-run`, `same-code-copy`): none has its own Location.

### Functions that belong to others

- Five `PerpMeta` and `SpotInfo` sequence visitors go to assets: the calling decoder carries the struct's
  expectation text.
- `0x2bdf8f0` (46,769 bytes) is the exchange work of block start, as the issue says.
- `0x46e7fe0`, `0x46e8790` and `0x46e87a0` are thunks to revm-precompile bn254 functions. They are next to the
  `chain_ext.rs` address sets, and only forward their arguments.
  Corrected 2026-12-19: they are HyperEVM `PrecompileEthFn` closures (owner evm, grade prior-packet), not revm
  code. RE-011-i3914-evm-bn254-istanbul-thunks rebuilt them; revm-precompile's own `istanbul_*` functions take an
  extra reservoir argument and are separate registered functions.
- `user_state.rs:239` is a single line inlined into eight bodies of 2,132 to 9,978 bytes. The inventory counts them
  as l1-shared; that Location does not support it.

### Two new readings

`0x421a680` (178 bytes) tests for a system address: true for twenty `0x22` bytes, or for any address from
`0x2000000000000000000000000000000000000000` through `0x200000000000000000000000000000000001869f` inclusive
(99,999 in the low bytes). Its file is not known; the grade rests on the constants and the component's scope.

`0x3d97650`, listed in the issue as an agent maintenance pass, is reached only through `0x44da740` from
`0x2c22790`, which has `books.rs` and `spot_meta.rs` Locations. Its owner stays unresolved.

## How far the file bracket can be trusted

Grade `file-bracket` assumes that a function between two functions of one file comes from that file. Hold-out
test: among functions whose Locations name one file, take each one enclosed by two others of the same file at
most 20 unwind ranges apart, and see whether it names that file too.

| Locations counted if used by at most | Same file | Other file |
| ---: | ---: | ---: |
| 2 functions | 54 | 4 |
| 5 | 75 | 6 |
| 12 | 101 | 10 |
| 50 | 195 | 19 |
| no limit | 797 | 57 |

That is 91 to 93% for functions that have a Location; those without one may differ. It is stricter than the
component-level neighbour rule, which [was right far less often](../RE-001-node115-neighbour-attribution-test/README.md).
Line numbers do not rise along a run, so position says nothing about order within a file.

### Second pass (12 verdicts added)

- `0x1ed1180` (11,662 B) is the JSON visitor of `AgentTracker`: it loads the text `struct AgentTracker` and the
  field names `user_to_main_agent`, `user_to_extra_agents`, `agent_to_user`, `address_to_nonce_set` and
  `user_to_pending_agent_removals`. Owner l1-shared (`agent_tracker.rs`).
- Eight map visitors from `0x2b54560` to `0x2b56ae0` carry only hashbrown 0.15.2 and serde_core Locations and no
  text; their callers are serde_json or rmp-serde deserializers. This is hashbrown's `HashMap` Deserialize impl,
  so they are dependency code, not first-party credit.
- `0x2bb68e0` (`qtys/impl_wei.rs:6`), `0x38bdbe0` (`spot_meta.rs:590`) and the spot token registration checks
  `0x3c48b40` go to assets, whose patterns cover `l1/qtys/*` and `l1/spot_meta.rs`.

### Third pass (15 verdicts added)

- Nine bodies carry only library Locations and no first-party text, so they are dependency instances:
  serde_json sequence and map access `0x1ddf3b0`, `0x1e2e860` (sole caller the `AgentTracker` visitor) and
  `0x1e3c060`; the alloc `BTreeMap` walk `0x3be6f50` (staking callers); std `Once::call_once` `0x46f3eb0`
  (evm-rpc callers); std `thread_local` access `0x4e36fb0` and `0x4e37090` (node callers); the indexmap insert
  `0x4e37a10` (callers reference `book/level.rs`); and `Iterator::eq_by` `0x4e55ff0`, already registered as
  rust-core.
- `0x5960e20` (`perp_meta.rs:163`), `0x5a00b00` (`spot_meta.rs`) and `0x5a00cc0` (`perp_meta.rs`) go to
  assets. #3914 lists the last two as l1-shared decimal scaling wrappers; their own Locations say assets, and
  main already registers them there.
- `0x57c3d80` loads the variant names `NodeArtifact`, `NodeMetadata`, `VisorMetadata`, `HotfixMetadata` and
  `PublisherBinaryMetadata`: release metadata of the node and visor, so node-runtime.
- Two more by their callees alone: `0x3d517e0` (435 callers) is rmp 0.8.14 `encode::write_uint` into a
  `Vec<u8>`, choosing a fixint or the u16, u32 or u64 writer; `0x41d4b30` is serde `Serialize` for a 2-tuple
  through rmp-serde (array length, then two `Tuple` elements), called only from `utils` `rmp_keccak256`.
- Rejected: `0x5b08a40` looked like `DebugMap::finish`, but its read-only references are the one-byte strings
  `[` and `]` that happen to sit before that message. It stays unresolved.

### Fourth pass (29 verdicts added, grade sole-caller-owned)

A new anchor `O:addr` says that `addr` is the only function referencing this one. verify.py reads every
four bytes of the unwind-covered code as a displacement that ends right after them (the form of call, jmp,
jcc, lea and rip-relative mov) and also checks every relocated pointer. Reading all byte positions over-reports
referrers, so the anchor can fail on a false hit but cannot pass on a missed one. A vtable slot is a relocated
pointer and is caught.

Grade `sole-caller-owned`: the only referrer of the function is a function already tied to l1-shared (owner
table proved, or an ownership packet, or an automatic copy of such a window). 29 leads meet it (14,237 bytes);
most are helpers called from one `ValueState` rmp serializer of the RE-008 consensus families, the rest are
called from `utils` `rmp_keccak256`, the raw signature tracker `add`, `begin_block` or Hyperliquidity readers.
The denominator packet accepts the grade only after it has checked the caller itself. Two new negative controls
(a wrong caller; `0x412c4c0`, which has three referrers) are rejected.

Not used: about 50 other leads also have one referrer, but it is a generic serde, serde_json or rmp-serde
driver, another component, or a lead, so the caller says nothing about the owner.

### Fifth pass (11 verdicts added, compared Debug formatters)

These 11 are compared windows, not uncompared functions: the derived Debug formatters of
RE-007-node115-stream-e2-debug-byte-matches, which the denominator listed as registered-claim leads (the only
evidence was their registration). Each body loads its type name with lea rsi and its length with mov edx, then
calls the core Formatter debug helper. The anchor is `S:<type name>`; type-owners.tsv of
RE-001-node115-function-owners gives the owner (all reviewed): Decibps (4) and Nonce (1) to l1-shared,
PriorityRate (4) to node-runtime, OrderBuilderInfo (1) to orderbook, SubBuilder (1) to fees. The six
formatters of other owners were moved in the registry in the same commit (that packet, l1_shared_moves.py, which
also checks the length immediates). `0x51f5840` was labelled PriorityRateLimit; it loads 12 bytes, PriorityRate.
Float `0x44db400` and Unverified `0x5b08b00` have no type-owners row and get no verdict.

### Sixth pass (3 verdicts added, 2 re-graded, text check tightened)

The S anchor now accepts only text that the function loads: a rip-relative reference into .rodata, or into
a relocated `&str` slot whose target is in .rodata, must start with the text. The earlier check also took
text that merely followed the referenced bytes within 256 bytes. Six named-string verdicts held only through that
fallback (`0x18039c0`, `0x1803f00`, `0x1ed1180`, `0x2f88180`, `0x2f88750`, `0x47db410`): each derive string is
in fact loaded through a relocated slot (`0x641d0a0`, `0x641d0b0`, `0x6420448`, `0x6462740`, `0x6462750`,
`0x6497b08`), so all six still hold, now for the right reason. A new negative control shows the difference:
the ExtraAgent MessagePack serializer `0x3be97d0` references the key n, which is followed in .rodata by
k and struct ExtraAgent; the old check accepted `S:struct_ExtraAgent` there, the new one rejects it. A second
new control (AgentTracker with 9 elements instead of 5) is rejected too.

Added: the Hyperliquidity struct serializers `0x2d1fb90`, `0x38bd8a0` and `0x5188a60` (677 B each, compared
windows that the denominator listed as registered-claim leads, labelled HyperliquidityState). Each loads the field
keys spot_to_range and ensure_order_bucket_guard, the two fields of `struct Hyperliquidity with 2 elements`
(hyperliquidity.rs, in the scope of #3914), with the same anchors as the accepted `0x38bd690`. Grade
field-names, owner l1-shared. The two SpotHyperliquidityRange serializers (`0x2d22660`, `0x58de770`) load
spot, order_ntl, max_px and ema: the four fields of ReserveAccumulator (exchange in type-owners.tsv, reviewed); they
were mislabelled and move to exchange in the registry in the same commit (RE-001-node115-function-owners,
l1_shared_moves.py check_fields). For the same reason the unresolved field-names rows `0x2d22840` and `0x58de5a0`
(they load the same four keys; the earlier reason read the bytes after spot as a key slab) now name exchange;
exchange registers both as ReserveAccumulator MessagePack writers. The three array-form rows that load only ema
stay unresolved.

### Seventh pass (1 verdict changed: the sweep owner selection goes to exchange)

`0x2a8ccc0` (1,653 B) was a lead only because the mapped inventory lists it (owner table rule `inventory`); it was
unresolved here. [RE-001-i3914-l1-shared-ownership-sweep-selection](../RE-001-i3914-l1-shared-ownership-sweep-selection/README.md)
shows what it does: it builds the set of users that the agent maintenance sweep `0x3be7fc0` keeps. New anchor
`DL:a:..:z:path` follows a direct call chain from the function and checks a Location file of its last link.

- Observed: its only direct caller is the exchange block start `0x2bdf8f0` (call at `0x2be4066`; exchange in this
  packet, grade inlined-callees). The `O` anchor fails: the byte scan also finds a field ending at `0x2a8ccc0` at
  `0x190a830` in `0x1909810`, but those four bytes (8c 24 18 01) are inside `mov [rsp+0x118], rcx` at `0x190a82e`, not a
  reference (disassembly in offline.log). So the anchor is `C:0x2bdf8f0`, which proves a caller but not that it is the only one.
- Observed: `0x2a8ccc0` calls rayon `0x29f97e0`, which calls the filter closure `0x24e5f90`, which calls `0x2c32960`
  five times (tags 0 to 4). `0x2c32960` references Locations of `l1/src/dex_registry/clearinghouses.rs`,
  `l1/src/spot_meta.rs` and `l1/src/qtys/mod.rs`. The closure also calls IndexMap `get` on exchange `+0x3c58`.
  `0x2a8ccc0` itself references no first-party Location, only core `iter/traits/accum.rs`.
- Inferred: the keep predicate is exchange balance state (clearinghouses and spot), and the set is built by exchange
  code before it calls the l1-shared sweep with it. Owner exchange, new grade `callee-location`. It is not an
  l1-shared function.
- Not settled: the owner table gives `0x24e5f90` and `0x2c32960` to `crate:rayon` (rule callers-dependency). The
  Locations of `0x2c32960` contradict that. Both are outside this inventory and get no verdict here.
- Two new negative controls: the same chain with `l1/src/agent_tracker.rs`, and a chain that skips the closure link.

## Limits

- 43 functions are unresolved (31 without any anchor), so this does not close the denominator. The table is a
  snapshot: functions may gain windows later, and `0x3d97a90` already has.
- `prior-packet` rows rest on the packets cited in #3914. Their anchors only check position, a call chain or a
  callee.
- The callers checked (except by the O anchor) are direct calls, jumps and address uses. Virtual calls are not resolved.

## Reproduce

```sh
python3 research/work-items/RE-001-i3914-l1-shared-residual-ownership/verify.py --order
python3 -m unittest tests.test_l1_shared_residual_ownership_115
```

Needs Capstone 5.0.7. Fifteen negative controls change one anchor or extent each. Output is in [offline.log](offline.log).
