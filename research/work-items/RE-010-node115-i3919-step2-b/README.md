# RE-010 · #3919 · Description updates from OutcomeDeploy

Both description setters now reproduce the complete #115 function bytes after
placement. The two earlier same-size candidates each reversed two stores on
the length-error path. This closes **18 differing bytes in two existing risk
windows** reached by exchange operations 4 and 6. It adds zero intervals.
The three 8,544-byte exchange dispatchers remain unmatched.

Linux x86-64 node #115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue lalalune/hyperliquid-source #3919. Original source and evidence base
`3cd8446c63d55ccd4a9908f5bf4388fc25984a79`. New work is MIT.
All addresses are linked ELF VAs with exclusive ends. The verifier maps
them through ELF sections. File offsets for these text ranges equal VA − 0x1000.

## Evidence

Change types: non-ui

Proof of change: [Rust setters](setters.rs), [deployment model](cases.rs),
[compiler inputs, raw and placed bytes, xrefs and frames](records.json),
[behavior comparisons](paths.json) and [proposed replacements](candidates.json).
[placed.bin](placed.bin) concatenates the two Rust functions after relocation.
The historical rows stay under `prior_candidate` with their original IDs.
No registry, imported evidence, progress gate or existing source was changed.

| Complete FDE | Raw before → now | Outside RELAs | Placed without masks |
| --- | ---: | ---: | ---: |
| 0x3c08910..0x3c08a5f outcome | 293 → 302 / 335 | 290 → 299 / 299 | 326 → 335 / 335 |
| 0x3c08d00..0x3c08e45 question | 282 → 291 / 325 | 280 → 289 / 289 | 316 → 325 / 325 |

Test results: Two serial builds of the revised source agree on both STT_FUNC
bodies, relocation sections, symbols, location payloads and frame inputs.
Unplaced, 0/2 are raw equal and 2/2 agree outside RELAs. Placed, 2/2
are raw equal, 0 masked-only and 0 unmatched. All 110 static comparisons
agree with the native Rust model. The 5,280 individual bit flips, four
truncations, 18 each of omitted fields, shifted fields, changed addends
and wrong destinations, two lookup swaps and two equivalent-location
substitutions were rejected. Six threshold mutations changed behavior.
Repository-wide checks belong to the coordinator.

Runtime logs: [Offline replay stdout](offline.log). Only the independent
Rust model runs natively. The target and comparison libraries are static
inputs. No remote query, captured execution or hosted check.

## Prior work and ownership

The seed catalogue has no inferred addresses. The [handler study](../RE-010-node115-outcome-handlers/README.md)
identifies the arms. The [processors](../RE-010-node115-outcome-deploy-processors/README.md)
reach the three dispatchers. The [owned pair guard](../RE-010-i3919-exchange-template-guard/README.md)
already uses a short-lived validation result on another path. Prior #3919
a/b and pair-a/b concern trading, Pc writers and JSON switches. The
[outcome](../RE-007-i3916-outcome-description-setter/README.md) and
[question](../RE-007-i3916-question-description-setter/README.md) setter
packets retain the two negative results. The newer outcome probe alone
rebuilds both historical function hashes.

At local recheck `3483a634ba9cdf32ecf21f2831f5073bf8270604` the root and
1,184 referenced code shards still have just those two overlapping rows
across the five ranges, both in `fp-risk.json`. Neither address is counted
as new exchange coverage. Replay reads only the original risk shard from
the pinned local Git object with lazy fetch disabled. It does not require
the checkout tip or later registrations to stay fixed.

## Observed control and data flow

| Dispatcher FDE | Arm 4 call via 0x64e7d68 | Arm 6 call via 0x64e7d90 |
| --- | --- | --- |
| 0x2c59960..0x2c5bac0 | 0x2c59af1 | 0x2c59f2e |
| 0x55cfe90..0x55d1ff0 | 0x55d0021 | 0x55d045e |
| 0x55d1ff0..0x55d4150 | 0x55d2181 | 0x55d25be |

At entry, state byte +0x2a8 equal to 1 yields 0x193, reason 7.
The high-bit tagged arm selects the map. The ID is at argument +0x20.
The caller checks membership before cloning argument +8 through
0x64df710 → 0x141e750. Even a 3,001-byte input with a missing ID returns
0xfc (outcome) or 0xfd (question) with ID at +8, without allocating.
The setter's own missing-ID response is 0x155 and it drops the owned text.

On a hit, the caller passes return storage at rsp+0x10, book at state+0xd8,
ID and the cloned descriptor at rsp+0x170. Map offsets within book are
+0x90 and +0xd8, bucket strides 160 and 120, key offsets +0x98 and +0x70.
The setters recheck membership. Success frees any allocated previous
description, moves the new descriptor into bucket +0x58 or +0x18 and
writes 0x1a2. Failure above 3,000 **bytes** frees the new allocation,
writes the length to result +0x18 and then writes 0x158 at +0. In the
central dispatcher both failures flow through 0x2c5a7c3 and 0x2c5ae60,
copying 112 bytes. Success writes only the tag at 0x2c5b46e.
The terms book, question and outcome are inferred from the existing models.

## Rust and placement

The changed fragment makes the intermediate result explicit. It carries
either the owned String or the rejected byte count. A separate 112-byte
return enum includes the accepted tag. Its width variant and the uninitialized
part of Excess represent layout only. Transferring the raw String parts once
retains the scalar moves in the previous model. The resulting difference
against the old objects is confined to +0xbb..+0xc4 and +0xb1..+0xba
respectively. The observed instructions are now `mov [rbx+0x18],r14`
followed by `mov word [rbx],0x158`. A trial using Result<String, usize>
with this explicit return enum emitted 345 and 338 bytes. Direct assignment
without the scalar transfer emitted 370 and 351 in a separate trial.
Neither trial supplies comparison credit.

Each body has nine four-byte compiler fields. [verify.py](verify.py)
resolves roles before comparing either body's operands. It writes signed
little-endian destination + addend − field VA, with addend −4 in each case.
No target bytes are used to construct the candidates.

* Two PLT32 calls use the dispatchers' own precheck targets. In the central
  copy 0x2c5aa07 and 0x2c5aae7 call 0x47172c0. Their next lookups at
  0x2c5aa17 and 0x2c5aaf7 call 0x3ed2280 and 0x3ed2b10.
* Four GOTPCREL frees and one bounds call select slots 0x64df4a0 and
  0x64df620. RELATIVE destinations are 0x635de30 and 0x1680cbf.
  The remaining PLT32 resolves to 0x63f0a50, whose JUMP_SLOT imports
  _Unwind_Resume. Outside witnesses include 0x3c05cf3 and 0x3c068b5.
* The PC32 panic Location has the compiled indexmap src/map.rs path,
  line 820, column 30. Matching content alone is ambiguous. The independent
  0x3c093d0 question-map access branches from 0x3c094b8 to 0x3c09578,
  whose LEA selects 0x6493b48 before the same panic call. 0x3c067f4 agrees.
* With target frame addresses supplied, the 72-byte FDEs at 0x1242fd0
  and 0x124306c agree after placing their CIE distances, initial PCs and
  LSDA references. Both 16-byte LSDAs at 0x2f7828 and 0x2f7850 agree
  directly. The 32-byte CIE at 0x103d604 agrees after binding its indirect
  personality reference to 0x64efa28. This checks frame contents at observed
  addresses without inferring link order. No vtable operand occurs here.

## Reproduce

From the repository root with the installed Rust 1.95.0 toolchain, Python,
pyelftools, Capstone, Git and GNU c++filt as recorded in the log, run

```sh
p=research/work-items/RE-010-node115-i3919-step2-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

[build.py](build.py) stages the MIT outcome probe under
`work/i3919-step2-b/`, retaining its Cargo.lock, companion exports and
allocator fixture. It remaps local dependency paths to the repository and
the vendored indexmap path to the compiler's recorded path. The workspace
uses indexmap 2.10.0, hashbrown 0.15.4 and equivalent 1.0.2. It builds
the baseline, replaces only the setter region in scratch, recompiles it,
then builds in a second empty target directory. It writes the tested
source delta to `work/i3919-step2-b/proposed.patch` for review. The
historical evidence should stay intact.

Cargo runs with `+1.95.0 build --offline --locked --release -j1`, incremental
off, ThinLTO, opt-level 3, overflow checks, 16 CGUs, symbol mangling v0
and saved temporaries. The old packet's pinned object reader extracts
the relocation symbols and Location. The case binary links the same setter
fragment, map types and indexmap rlib with the standard allocator, omitting
the fixture allocator and unrelated exports. Compiler commands and input
digests are in build.py and records.json. The full Rust Location is checked against the authenticated probe before
displaying its indexmap-relative name. Moving the checkout changes Cargo
object-name hashes and generated Rust and LLVM symbol disambiguators.
Replay writes the local report to work/i3919-step2-b/records.json and
compares it with the archive under a one-to-one renaming of only those
hashes. The full instructions, RELA bytes, roles, targets, CGU numbers,
frames and behavior must agree exactly. The optional `--record` flag
regenerates only this packet's comparison outputs.

## Behavior limits

[paths.py](paths.py) interprets the actual caller, String clone and setter
instructions using tools/x86_115.py. Inputs in paths.json give operation,
route (0 direct, 1 dispatch, 2 disabled), map length, ID, new byte length
and old byte length. Keys run from 1 to the count. Multibyte text exercises
2,999, 3,000, 3,001 and 3,002 bytes. Outputs give tag, defined payload
or zero, and the replaced key or zero. The 54 Rust vectors supply 26
direct checks and 28 dispatch cases repeated at three callers. Lowering
the compare immediate by one on the interpreter overlay rejects 3,000
and releases the new allocation instead of the old one on all six edges.

Allocation success, deallocation and memcpy use checked hooks. For maps
with two entries the hash and index helpers receive checked arguments and
return synthetic lookup results. Empty and singleton lookups are inline.
The model checks the resulting descriptions and static release trace.
It leaves allocator failure, unwind execution, actual multi-entry probing,
other arms, upstream authorization, whole-call-graph identity and the
original enum definitions open. The next step is to follow the two
multi-entry lookups through their bucket selection with a full map fixture.
