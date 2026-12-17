# RE-001 #3929 w14n21: recover four-way JSON enum dispatch and numeric helper

Component: serialization, with action-wire caller context. Sole target: Linux x86-64
node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `e1809c5c0c0feef690aaab3cecda7ae7914f8964`, the locally available
`refs/remotes/coordinator/w14`. Branch: `codex/repair-w14n21`.
All work was through the authorized controller in the private Boat checkout.
No target execution, networking, builds, registry updates, or gate changes.

## Blocker and scope decision

`before.log` preserves the requested regression: five tests, one failure and one
error. `verify_committed()` rejects `[0x28dd9a0,0x28ddb09)` because the same
extent appears in RE-002-i3929-p12-vote-action-pretty-json/records.json.
The CLI also fails for this reason. This is not a missing-index or tool problem.

`blocker-records.json` contains the exact two focused records. Replay verifies
both against their current files, source-body slices, relocation-qualified
comparison, and the authentic target FDE. The wave4 record independently pins
the target-body hash. No historical Git objects or whole-registry hash is needed.
The sibling README explicitly distinguishes its 603 candidates from eight
registered dependency functions; it makes no first-party ownership claim.
The old census nevertheless treats all sibling records as conflicting ownership.
This is a schema/ownership distinction, not corrupt machine bytes.

No test or old proof was changed. Merely ignoring this sibling, accepting exact
interval duplicates, or dropping the packet-wide gate would weaken the existing
requirement. A general ownership distinction would require evidence for all
intersections and is outside this narrowly assigned fix. The regression remains
a real unresolved validation gap, not an expected-failure test. The authorized
fallback was used: new detailed function/ABI recovery in the affected serializer
area. This submission does not claim to repair the full regression.

## New recovery and prior overlap review

The full helper FDE is `[0x2834a20,0x2834e01)`, 993 bytes. Prior work already
mentioned this address and its unmatched status. This is not first discovery of
its address. The prior README also noted reference-valued late loading; that observation is
not claimed as new. The new result is the caller's complete four-way discriminant
and literal map plus an instruction-grounded ABI, formatting and
control-flow recovery with independently authored semantic checks, caller
argument trace, decimal table binding, and corruption controls.

The sibling vote-action README lists it under **Not matched**. Prior linking
experiments (including json-map-entry-specializations-link and
json-variant-fields-link) retain it as `credited: false`, length 993 and hash
`35167ec157a1b698be25d554f0e1682c24134e0a6d2532c284d58a25d3b8ece9`.
`overlap-search.txt` retains the broader address search, including duplicate
censuses; these references are not erased or counted as new identity credit.
Current research/byte-windows.json has zero intersecting windows. Independently
scanning both records.json and census.json sibling interval schemas also finds
zero intersections. Replay repeats both checks and rejects a synthetic ownership
collision. The 339-byte caller is additionally recovered below; the decimal converter
is context evidence only. Neither recovered function has current ownership
overlap in either checked schema. No shared registry entries are introduced.

## Observations from actual bytes

Addresses below are original ELF virtual addresses, not file offsets. FDEs are
parsed afresh from `.eh_frame`; generated index files are not replay inputs.
`findings.json` records the three exact FDEs and hashes. The `.asm` files contain
complete raw instruction bytes and Capstone disassembly for each.

- Entry RDI points to a context: offset 0 is an output-buffer pointer; +8/+16 are
  an indentation byte pointer/length; +24 is depth; +32 is a boolean-like state.
  The buffer uses +0 capacity, +8 byte pointer, +16 current length, as observed
  from checks, stores and pointer arithmetic. These are inferred field names.
- At 0x2834a2e..0x2834a50, depth `UINT64_MAX` branches to a non-returning-call
  candidate at 0x2834df4. Otherwise depth increments and state becomes zero.
- The function emits `{`, newline, then `depth+1` copies of indentation. An
  empty indentation slice skips the copy loop. All 30 explicit branch edges
  land on decoded instructions inside the complete FDE.
- RSI/RDX supply a key slice to 0x25bf330, surrounded by quote stores. After it
  emits the little-endian word `0x203a` (`: `), 0x2834b7a reloads the saved RCX
  pointer; **0x2834b7f dereferences the payload at that time**, rather than
  caching its value on entry. This late load is the concrete ABI distinction
  that validates the previously unmatched reference-valued helper lead.
- 0x2834b87 calls 0x25fba40 with a 64-bit value and a local scratch buffer.
  The latter is a complete 322-byte FDE. It uses unsigned comparisons, groups
  of 10,000, and the exact `00` through `99` byte-pair table at 0x5f1383,
  returning a pointer in RAX and length in RDX. Decimal conversion is strongly
  supported; no claim of public-crate version identity is made here.
- The helper copies the returned bytes, sets state to one, restores the original
  depth, emits newline, emits `depth` copies of indentation, emits `}`, and
  returns zero in EAX. There are ten direct buffer-growth calls to 0x231e050,
  one key-helper call, one numeric-helper call, and four indirect call sites.
  Indirect callee closure is not established in this packet.
- The caller FDE `[0x28dc570,0x28dc6c3)` has a tail path 0x28dc5d4..0x28dc5f3
  that passes payload-address +8 in RCX, the key `m` at 0x5feb5d in RSI with
  length one in EDX, and the context in RDI, then jumps to this helper. Replay
  checks the complete argument-setting sequence and literal independently.

Under the inferred valid-context ABI, this supports the formatting shape
`{\n<indent repeated d+1>"<escaped key>": <decimal value>\n<indent repeated d>}`.
This is a semantic inference, not a captured execution result. Allocation,
escaping, panic semantics, malformed context behavior and all callers remain
outside the established closure. No unlicensed source is copied or proposed as
Rust implementation.

## New complete caller dispatch recovery

The 339-byte FDE at 0x28dc570 reads a 64-bit discriminant from the input's first
word. Its four signed i32 table entries at 0x5fc344 are relative to the table
base, not instruction-relative. Replay resolves actual bytes to this map:

| Input discriminant | Branch entry | Literal/shape |
| --- | --- | --- |
| 0 | 0x28dc584 | quoted one-byte `e` |
| 1 | 0x28dc5f3 | quoted one-byte `n` |
| 2 | 0x28dc5ac | quoted one-byte `t` |
| 3 | 0x28dc5d4 | object key `m`, numeric payload at input +8 |

The three unit paths converge on 0x28dc619 with key length one, pass through
the same escaping helper, append the closing quote and return zero. Their
reserve paths rejoin those stores. The fourth path performs the verified
reference-valued tail transfer to the 993-byte helper. The table entries and
all four referenced literals are bound to target bytes independently of the
caller body hash. This resolves discriminant ordering and the payload offset
that the earlier "Not matched" address lead did not supply. A focused prior
README/script address search is retained in caller-search.txt. Broad compiled
comparison records are not mistaken for new discovery or function credit.

There is no discriminant range check between the initial load and indirect
jump. Valid-input variants 0..3 are established; invalid discriminants, Rust
type identity, ABI guarantees on external callers, and behavior on malformed
memory are not inferred. No vulnerability or exploit analysis was performed.

## Reproduce and validation

Run from the repository root (no arguments):

```
python3 -B research/work-items/RE-001-i3929-w14n21-json-late-value/replay.py
python3 -B tools/run_tests.py tests --only test_first_party_serialize_wave4_census_115.py
make verify
```

Environment: Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42.
`doctor.log` preserves installed tool availability and the incomplete rebuild
status; Ghidra was unavailable and was not needed. `make index` and
`python3 -B tools/fde_extents.py --release 115` generated ignored indexes;
their logs are retained. Static objdump range inspections were also used.
The replay depends on the existing repository ELF/FDE parsers and comparator,
not an external service or a path-specific generated object. No masks apply to
the recovered helper; its complete body hash is exact. Only the old blocker
records use their preserved relocation masks for their source comparisons.

`replay.log`: all three FDE/body identities, 32 helper and 10 caller instruction checkpoints,
caller sequence, digit table, live ownership checks, and focused blocker records
pass. The helper decodes to 248 instructions and 30 branch edges. Eight controls
reject mutations to the overflow sentinel, colon-space output, late dereference,
indent-loop branch, caller switch table, FDE end, ownership interval and target identity. The four helper mutations and switch-table mutation
test semantic validation directly, independently of the full body hash.
`before.log` and `focused-after.log` retain the unchanged regression failures.
`verify-before.log` and `verify-after.log` record input/import/manifest checks.
Full-suite validation belongs to the coordinator and was not duplicated.

## Remaining gaps and next step

No Rust build or equivalence claim, new compared-window credit, or full-scope
acceptance gate is requested. Existing unmatched comparisons remain unmatched.
Next: independently reconstruct this reference-valued pretty-JSON adapter and
compare its complete function, including growth/escaping/panic call closure.
Separately, the census ownership model needs a reviewed distinction between
candidate observations and ownership claims before its failure can be repaired.
