# RE-001 #3929 worker 9: ABCI rates newtype complete control flow

- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Baseline: `d5b5674f36e497e62eba497860bcba06577a1536`, available `refs/remotes/coordinator/w14` at branch creation. Branch: `codex/repair-w14n9`.
- Component: ABCI serialization call path. This shared serializer is reached by other components too; exclusive first-party ownership of its implementation is not asserted.
- Claim: static recovery of the complete, previously unregistered 676-byte function at ELF VA `[0x52f88e0, 0x52f8b84)`. No reconstruction, compiled comparison, new registered coverage or full-scope gate.
- Changed files: this new packet only. Existing tests, evidence, registries, source and tools remain untouched.

## Blocker investigation and retained negative evidence

The reported failure was `tests/test_abci_i3923_relocations_115.py` at coordinator revision `7d372a5f08`. On the newest supplied remote-tracking revision above, the exact requested command passes all three tests, including staged coverage and post-merge idempotency. `focused-before.log` retains the complete result. Consequently no test fix is justified; this packet follows the expressly authorized new-function fallback. No historical Git objects were needed to replay or recreate that earlier failure, and this packet does not claim to diagnose its cause.

`make doctor` reported static analysis ready but exact rebuild not ready. Rust 1.95.0 is present; 1.94.1 and Ghidra are absent. These do not block the supplied Python regression or this static proof. Initial `make verify` passed 10,841 packet manifests / 79,510 entries, retaining the existing one grandfathered unresolved manifest row. Existing ignored `work/index/node-115-fde.tsv` was available; no index generation was needed. Replay independently parses the actual ELF FDEs rather than trusting that index.

## Distinct contribution and overlap review

The existing `RE-004-node115-vip-fees-rmp` packet observes that this callee emits four f64 values and explicitly leaves the callee unmatched. `RE-004-node115-fee-day-rates-parent-rmp` identifies the newtype call. `RE-009-state-encoder-layout-115` records caller field layouts. The residual ledgers list the FDE; the vendored-crates owner table calls it undecided. The `RE-004-node115-fees-owner-inventory/records.json` row labels this function `fees-exclusive` and lists `0x56795d0` among its callers. That historical attribution is retained, not silently promoted or rewritten: the current registered outer callers independently establish an ABCI use of this shared helper. These are prior observations, not discoveries claimed here.

New here: full instruction and control-flow closure, exact `_ExtStruct` rejection, both mode arms, all per-element failure exits, both growth/retry arms and their error return, and an independently replayed ABCI call chain. The current expanded registry has no overlap with this extent. The outer functions at `0x5480950` and `0x5481900` each have one current first-party ABCI owner. Their calls at `0x5480b7a` and `0x5481b2a` resolve to `0x56795d0`, whose call at `0x567971c` resolves to the newtype helper. Those edges are decoded from actual bytes. No neighbor-based ownership inference is used. Replay checks live ownership and rejects any new overlap instead of pinning a full-registry hash or silently tolerating it.

The candidate `0x5321240` suggested by an older high-exchange-maps packet was investigated and rejected for this task: the current registry already credits it as `node115-trading-state-encode-5321240`, a foundation/vendored-crates generic. This packet claims no new recovery for that candidate.

## Observed instruction contract

All coordinates are native ELF VAs, mapped through section addresses/file offsets; no rebasing or displacement normalization. `records.json` preserves every instruction of the selected FDE, focused caller/helper spans, FDE records and exact literals. `function.asm` is a second decoder's full selected-function listing, with trailing display whitespace removed after `git diff --check` rejected eight objdump continuation lines. `diff-check-before.json` retains that negative result verbatim as an escaped string; instruction bytes are unchanged. Its nearest dynamic-symbol labels are objdump presentation artifacts, not recovered function names.

At entry, RDI is saved as the output record, RSI as the serializer, and R8 as the payload pointer. RDX/RCX supply a name pointer/length. At `0x52f8901`, length 10 selects a qword and word comparison against `_ExtStruct`. Exact equality branches to `0x52f8a2e`: output tag `0x8000000000000002`, pointer to the 21 bytes `expected i8 and bytes` at `0x9205ed`, and length 21. That arm reaches the common return without appending an array or calling a writer.

Ordinary names reach the mode byte test at serializer `+0xc`. Both the equal-to-2 arm and the other arm append byte `0x94`, a four-element MessagePack fixarray marker. Their code differs in when the first f64 is loaded/saved across growth. Calls to `0x4e380c0` consume payload offsets 0, 8, 16, 24 in that order. There are five static call sites because the first element has two mode-specific sites; each successful path calls this helper four times. The focused helper evidence shows `0xcb`, a bit transfer from XMM0, `bswap`, an eight-byte store and length increment: these are binary64 payload bits written big-endian, with no arithmetic conversion in that inspected path.

After each element call, RAX must equal 2 to continue. Failure branches converge on `0x52f8a21`, storing the base tag `0x8000000000000000` and the returned RAX/RDX pair. This is not a rollback path: earlier marker/payload writes are not undone by this function. After four successes, a stack record is formed with the base sentinel and count 4 and passed to `0x5324f50`. Its inspected sentinel arm returns tag `0x8000000000000004`; the wider helper body is outside this packet's recovery claim.

Each initial full-buffer arm computes twice the current length modulo 64 bits and selects that result when unsigned >=9, otherwise 8. It calls `0x5963650` with alignment/unit arguments 1, then tests the returned tag. On failure, `0x52f8b25` returns the base tag, zero and `0x2600000003`. On success it updates capacity/data, reloads length, and retries the append; a still-full buffer reaches `0x5963a10` with a one-byte request. Both retry paths return to their respective marker stores. No claim is made here about allocator internals, overflow validity for impossible vector states, or the semantic enum names behind those numeric tags.

The ABCI caller copies 32 bytes from its input offsets `+0x68` and `+0x78` to the stack, supplies the exact 15-byte name `FeeRateMapSerde`, and conditionally emits the five-byte key `rates`. Thus the ABCI path cannot take the helper's ten-byte extension-name arm. Original domain types, original Rust source, and all external callers remain unresolved.

## Proof and controls

`replay.py` runs without arguments from the repository root. It verifies the manifest, complete target digest, focused range hashes and instruction bytes, authenticated FDE/header membership, complete candidate decoding, internal branch targets, reachability of every instruction, one common return and all ten direct call destinations. Semantic instruction predicates are checked separately from the archived body hash.

Seven mutations are supplied directly to the semantic checker without the body-hash guard: array width, field offset/order, name length, name bytes, error-branch inversion, growth threshold and call displacement. All must be rejected. Truncation, a synthetic registry overlap, and wrong ABCI caller ownership must also be rejected. A separate digest control rejects one bit flip at each of the 676 body byte positions. These are static corruption controls, not execution of the target or dynamic behavioral fixtures.

## Reproduce and evidence

Working directory: assigned repository root on the authorized Linux build checkout. All work was controlled with the supplied `./run`. Python 3.12.3, Capstone 5.0.7, GNU objdump 2.42. Existing repository `elf_index`, `fde_extents` and `byte_progress` are read-only dependencies. No Ghidra, network, target execution, Cargo build or historical objects are required.

```sh
make doctor
make verify
python3 -B tools/run_tests.py tests --only test_abci_i3923_relocations_115.py
python3 -B research/work-items/RE-001-i3929-w14n9-abci-newtype-cfg/replay.py
objdump -d -Mintel --start-address=0x52f88e0 --stop-address=0x52f8b84 artifacts/node/115/hl-node
make catalogue-check
make reproduce
git diff --check
```

`make verify` and the focused rerun pass; `make reproduce` reproduces both retained inventories. `make catalogue-check` fails with `Stale catalogue: research/catalogue/byte-coverage.json; run make catalogue`. No tracked file was modified before that check, and the coverage generator reads the unchanged registered evidence rather than this unregistered packet. The generated catalogue is deliberately left untouched. This residual repository failure is not counted as a pass.

`validation.log` records repository/focused checks, and `replay-result.json` records the static proof. The complete manifest covers every packet file except itself. The full test suite is intentionally left to the coordinator as instructed.

## Remaining gaps

No licensed-source reconstruction or source-body comparison was attempted. Helper internals beyond the focused spans, all callers, unwind behavior beyond FDE boundaries, exact original types, allocation failure behavior across helpers, and whole-component equivalence remain open. CFG reachability is structural; it does not assert that every edge is feasible under valid serializer invariants. No completion gate is changed. Next bounded step: independently compile the four-f64 newtype with the already-pinned licensed rmp-serde dependency and compare the complete function, including growth and error branches, without masking destination mismatches.
