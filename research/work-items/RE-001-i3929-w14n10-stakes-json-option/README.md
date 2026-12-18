# RE-001 / #3929 / w14n10: optional stakes JSON field path

- Component: consensus, with a serde_json field-adapter dependency.
- Sole target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `d5b5674f36e497e62eba497860bcba06577a1536`, the available
  `refs/remotes/coordinator/w14` when the clean checkout was branched.
- Status: new bounded static function recovery, **not** a compiled Rust match.
- Intended files: this new packet only. No existing test, proof, implementation,
  registry, imported evidence, generated catalogue or acceptance gate changed.

## Reported blocker and fallback

The assignment reported a failure of `test_consensus_json_value_serialize_115.py`
from the coordinator's regression at `7d372a5f08`. That failure's traceback was
not supplied. On the assigned available tip, the exact requested command passed
all four tests, including the two clean offline harness builds and archived
record reproduction. A second captured run also passed (see
`focused-regression.log`). This does **not** establish the historical failure's
cause or a particular fixing commit. No historical Git object is needed by replay.
There is no justified test fix, so the explicitly requested fallback was used.

The adjacent excluded bodies `0x4ec89e0` and `0x4ec9dc0` were considered but are
already owned by the serde-json-newtype-variant and consensus-identity-batch-32
packets. They are not claimed here. A fresh scan of the current top-level registry
and every shard finds no overlap for the two bodies below. The existing
same-destination-duplicates census includes `0x5110840` only in an equal-length
580-byte family explicitly marked **no shape filter**; that is a candidate lead,
not this field/option path recovery. No existing negative evidence was modified.

## Newly established target facts

All addresses are original ELF virtual addresses. `findings.json` contains the
full bytes, file offsets, exact `.eh_frame` records, complete Capstone instruction
listings and decoded call/RIP references. The replay derives these again from
the authenticated ELF, without reading the ignored index or using an analysis
provider's inferred boundaries.

| Range (exclusive end) | Bytes | Bounded role |
| --- | ---: | --- |
| `0x4d52510..0x4d52680` | 368 | niche-selected null or two-field stakes value serialization |
| `0x5110840..0x5110a84` | 580 | field adapter that calls that value serializer, inserts/drops the result, and rejects raw-value mode |

The already-owned `0x595f490..0x595f649` is caller context only (zero new credit).
Its current consensus owner and target hash are checked independently. Its
call at `0x595f53a` passes the literal `stakes` (length 6) and input pointer +32
to `0x5110840`. Its next field is `jailed_validators` at input +0.

### Value serializer observations

1. `0x4d5251f` loads `0x8000000000000001`. Equality with the first input word
   takes `0x4d5252e`, decrements that value, and writes only the output tag
   `0x8000000000000000`. This path bypasses map construction and both fields.
2. The other path requests a two-field map through GOT slot `0x64e6440`.
   Its `R_X86_64_RELATIVE` addend is `0x5c558a0`, the established map constructor.
3. The first key is exactly the 18 bytes `validator_to_stake` at `0x917330`.
   It passes input +0 to `0x51120f0` at call site `0x4d525c3`.
4. Only a zero return proceeds to the second field: the input advances by 32
   bytes, and the 15 bytes `hard_validators` at `0x917342` are passed to
   `0x510f740` at `0x4d525e3`.
5. A nonzero field return is stored at output +8 with output tag
   `0x8000000000000005`; the partial map is dropped through `0x4df8560`.
   Both zero returns reach the end slot `0x64e6448`, whose relative addend is
   `0x5c55a00`. The landing pad also drops the partial map before unwinding;
   its secondary cleanup path calls the panic-in-cleanup slot.

Inference: this is an `Option`-like stakes payload represented by a capacity
niche, emitted as JSON null or `{validator_to_stake, hard_validators}`. The
actual private Rust type name and exact field types are not established by
these instructions. The payload's field offsets and wire names are observations.

### Field adapter observations

- The main path copies the key, clears/replaces the pending key at offsets
  +72/+80/+88, then calls `0x4d52510` at `0x51108fd` with the original field value.
- Tag `0x8000000000000005` identifies the error branch. That branch frees a
  nonempty key and returns the error pointer. A non-error value is passed to
  `0x4ef0f40`; an overwritten non-sentinel result is dropped via `0x50f0750`.
  Successful insertion returns zero. The unwind pad frees the copied key.
- The alternate mode is selected by `xor eax,eax; cmp rax,[rdi]; jo` at
  `0x5110861`. It checks key length 30 and two overlapping 16-byte constants
  spelling `$serde_json::private::RawValue`. Even the equal-token path falls
  through to the same error constructor: the comparison at `0x5110a29` has
  no conditional consumer before the error call. All these paths store error
  code 10 and call through `0x64e0b08` (relative addend `0x5c54800`).
- The token and mode structure agree with the repository's MIT/Apache-2.0
  serde_json 1.0.154 `src/value/ser.rs` `SerializeStruct::serialize_field` and
  `RawValueEmitter`. This is attribution context, not a compiled-code claim.

An E8 candidate scan over all `.text`, followed by decoding each hit from its
actual enclosing FDE, finds the two direct edges
`0x595f53a -> 0x5110840` and `0x51108fd -> 0x4d52510`. This does not count or
exclude indirect calls, tail calls, data-held pointers, or other entry mechanisms.

## Reproduce and controls

From repository root, without arguments:

```sh
python3 -B research/work-items/RE-001-i3929-w14n10-stakes-json-option/replay.py
python3 -B tools/run_tests.py tests --only test_consensus_json_value_serialize_115.py
make doctor verify
```

Only the local repository and authenticated target are read. The packet replay
executes neither target nor harness and needs Python, Capstone, and the existing
Python ELF/FDE readers. The focused existing test builds its harness offline;
it does not execute it. Tools and commands are recorded in `validation.log`.
No provider/decompiler, public networking, private fixture, signing or chain action
was used. The original ignored FDE index already existed; replay parses ELF
unwind records afresh and does not trust that index.

The complete manifest covers every packet file except itself. Replay rejects
wrong target identity, shifted/truncated FDEs, every one-byte low-bit flip across
both new complete bodies (948 controls), altered semantic instruction anchors,
key/token bytes, a changed map-constructor GOT destination, and an injected
interior ownership overlap. The semantic controls run without a body-hash
shortcut. Full decode and branch destinations must reproduce the fresh record;
all RIP references and direct callees are retained. No normalization masks or
relocation-byte exclusions are used for this static evidence. Original target
bytes in `findings.json` are explicitly observation data, never candidate code.

## Limitations and next question

Two actual functions / 948 bytes have fresh bounded static recovery. There are
**zero new compiled comparisons, zero registered windows, and no gate changes**.
Hash and mutation checks protect evidence integrity, not semantic equivalence.
The end-to-end JSON behavior is inferred from static data/control flow and known
serializer entrypoints; the captured node was not run. All callee identities,
body hashes and GOT destinations are recorded, but their transitive semantics,
allocator failure behavior, unwind tables beyond the FDE/LSDA locations, and
complete data/vtable closure are not proved here. In particular `0x51120f0`'s
map iterator semantics remain open. The earlier packet's unmatched 759-byte
map-field helpers and the existing full-scope gaps remain open.

Next bounded question: independently reconstruct the optional stakes payload
and its `0x51120f0` map-field helper using these concrete names, offsets, niche
and error controls, then compare full Rust bodies and all relocation referents.

## Evidence

Change types: non-ui

Test results: the requested focused regression passed twice at the named base;
packet replay and final repository verification are in `validation.log`.
The coordinator retains full-suite responsibility; this worker did not run it.

Proof of change: fresh exact-target FDE, byte, branch, literal, GOT and caller
recovery for two currently unregistered functions; replay rejects the listed
mutations and overlap. No purported fix is substituted for the unreproduced test
failure.

Runtime logs: `focused-regression.log`, `validation.log`, and `replay.log` are
offline analysis/test records only. No captured runtime was executed.
