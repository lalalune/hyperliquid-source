# RE-010 #3920: How does the #115 adapter `0x29467e0` build the raw 11 (`setSubDeployers`) action image, and does the dispatcher get the adapter's own out pointer?

- Component ID: `dex-registry` (issue #3920).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `2974bcce7ce69f63ca50ae3ec35927bdc89f8dd5`. No reference
  source was used.
- Claim status:
  - Observation: the FDE extents, anchors, strings and table entries in
    [`validation.txt`](validation.txt), and the records in [`records.tsv`](records.tsv). Each record
    runs the adapter `0x29467e0` from its entry in `tools/x86_115.py` until it returns. The
    interpreter only reads the ELF; the captured node is never executed.
  - Inference: role names ("adapter", "identity record lookup", "state"); that the record byte
    +0x3c is an account mode, read from the 0x185 text; that the arm table and the serializer
    table index the same `Hip3DeployAction` variants. The serializer and the adapter receive the
    same value per
    [`RE-007-node115-hip3-disabled-state-writer`](../RE-007-node115-hip3-disabled-state-writer/README.md)
    (Action+8 at `0x2bd3405` and through `0x2c1c680`).
  - Inference: the copy names "timed" and "recording" follow
    `RE-010-node115-class-gated-wrappers` and `RE-010-node115-dispatch-switches`; that
    `0x5201f30` is the `Hip3DeployAction` clone (its arm 11 writes the same image as the
    adapter's inline arm 11).
  - Open: what the record byte values mean, and the lookup's hash path (more than one element).
  - `registry::deploy_account_gate_allows` is independently written and only compared with
    [`gate.tsv`](gate.tsv) and `records.tsv`.
- Scope included: the adapter from its entry: the identity copy, the lookup `0x2a8a770` on its
  one-element path, the account gate, the arm dispatch on the value's byte 0 (table `0x5fe548`),
  arm 11 `0x2946ad2`, the join `0x294766f` and the call at `0x294767d`. Two modes: the dispatcher
  call hooked (10 records, and a 72-run grid of the account gate in `gate.tsv`), and the
  dispatcher run from its bytes on the 29 vectors of
  [`RE-010-node115-set-sub-deployers-action`](../RE-010-node115-set-sub-deployers-action/README.md).
  A third mode runs the timed and recording copies of the stack (the wrappers `0x52563e0` and
  `0x52562e0`, the lookup `0x4ef4480` and the clone `0x5201f30`) with their dispatcher copies
  hooked, on the same 10 vectors and 72-run grid ([`twins.tsv`](twins.tsv)).
  The call sites in `0x2c1c680`, the three routers and the other two callers of the wrappers, and
  the `Hip3DeployAction` serializer `0x28c25c0` are decoded only. A byte scan of `.text` and the
  relocations lists every static reference to the three dispatcher copies, the three gated
  entries and the clone.
- Scope excluded: the other 17 arms (arm 14 serves only as a control); the checks `0x2c1c680` makes
  before its call (run in `RE-010-node115-deploy-route-checks`); the lookup's hash path (`0x2b6e540`, `0x26fe6d0`, and `0x4ef4560`, `0x4eff000`
  in the generic lookup) and its lazy fallback record; the dispatcher copies `0x55b2720` and
  `0x55aca20` as code (they are decoded, not run, and are **not** validated against the action
  packet's `oracle.tsv`); the action decoder and signature checks; any progress gate.

## Answer

The dispatcher gets the adapter's own `rdi`. The adapter keeps it in R13 (`mov r13, rdi` at
`0x29467fa`). Arm 11 reuses R13 as the item count, so it saves the pointer at `[rsp]`
(`0x2946b1b`) and restores it (`0x2946bda`). It then jumps to `0x294766f`, past the join's
`mov r13, rbx` at `0x294766c`. The join passes `rdi = r13`, `rsi = r15` (the adapter's `rcx`,
the state), `rdx = r14` (the adapter's `rdx`, the identity pointer) and `rcx = rsp+0x20`, the
image. After the call it returns R13 (`0x2947682`) and frees nothing: no record shows a `free`
call.

Raw 11's branch is entry 11 of the arm table `0x5fe548`, through the `jmp rax` at `0x294685d`,
which reads the value's byte 0 (`movzx eax, byte [r12]` at `0x294684a`). **Not raw 11's
branch:** the `jmp rax` at `0x2947603` (table `0x5fe590`). It ends a
block `0x294759c..0x2947605` that only arm 17 (`0x2946ff9`) enters, through `je 0x294759c` at
`0x2947008` and `jmp 0x29475a1` at `0x294703a`. A linear sweep of the whole adapter
(6,160 of 6,160 bytes) finds no other branch into the block and no arm-table entry inside it,
and a `jmp` ends the instruction before it. No record executes an instruction in it.

The image is a clone of the value. Arm 11 reads only the value's tag byte and the two
(pointer, length) pairs, never the capacities:

| image field | value written | from the value | instructions |
| --- | --- | --- | --- |
| +0 (u8) | 11 | not copied: an immediate | `mov byte [rsp+0x20], 0xb` at `0x2946bd5` |
| +1..+7 | not written | none: identity bytes 1..7, left by the lookup copy | `movaps [rsp+0x20], xmm0` at `0x2946807` |
| +8 name capacity | the name length | +0x18 | `0x2946ad2`, then `0x2946bc6` |
| +0x10 name buffer | `malloc(len)` holding the bytes, or 1 when the length is 0 | +0x10 (read only if the length is not 0) | `0x2946ae6`, malloc `0x2946af2`, memcpy `0x2946b10`, `0x2946bcb` |
| +0x18 name length | the name length | +0x18 | `0x2946bd0` |
| +0x20 item capacity | the item count | +0x30 | `0x2946b1f`, then `0x2946bb7` |
| +0x28 item buffer | `malloc(22 * count)` holding the items, or 1 when the count is 0 | +0x28 (read only if the count is not 0) | `0x2946b3a`, malloc `0x2946b5b`, loop `0x2946b80..0x2946ba8`, `0x2946bbc` |
| +0x30 item count | the item count | +0x30 | `0x2946bc1` |

The item loop copies each 22-byte item as bytes 0..1, 2..17 and 18..21 with a stride of 0x16 on
both sides. The value bytes read are `+0x0,+0x10..+0x1f,+0x28..+0x37`, or
`+0x0,+0x18..+0x1f,+0x30..+0x37` when both lengths are 0. Value +8 and +0x20, the capacities,
are never read: setting both to 0, all ones or `0x4142434445464748` leaves every image unchanged
(3/3 in each of the 8 records that reach the call). The adapter does not bound the lengths
either. A 101-byte name and 101 items are cloned like any other; the dispatcher refuses them
(0x158).

The value has the layout the serializer `0x28c25c0` gives `Hip3DeployAction` variant 11. Its
table `0x5fbdf4[11]` = `0x28c2852` passes the type name `Hip3DeployAction` (`0x455470`), variant
index 11, the variant name `setSubDeployers` (`0x5fef01`, 15 bytes) and two fields: `dex` at value
+8 and `subDeployers` at value +0x20. The image therefore has the layout that the action packet
built by hand: tag byte 11, name String at +8, Vec of 22-byte items at +0x20. The caller
`0x2c1c680` passes `rdi = rbx`, `rsi = rbp`, `rdx = rsp+0x40` (a 20-byte identity copy) and
`rcx = r14` at `0x2c1c9e1`.

## The account gate before the dispatch

Before the arm dispatch, the adapter copies the 20-byte identity and calls `0x2a8a770` (state,
copy). It then reads byte +0x3c of the returned record. A byte of 4 needs state +0x7b8 set
(`0x2946821`). Any other byte passes below 3 (`cmp al, 3; setb al` at `0x294683c`) and otherwise
needs state +0x7b9 (`or al, [r15+0x7b9]` at `0x2946841`). A failure writes out +0 = 0xf and
status 0x185 at out +0x10 (`0x294682b`, `0x2946832`). The adapter then returns without reading the
value, allocating or calling the dispatcher. Status 0x185 is tag 389 of the action-error Display
`0x46ef710`: table `0x7d8c1c[0x185]` = `0x46f1c40` writes the 46 bytes at `0x7de28f`,
`Action disabled when unified account is active`.

| record byte +0x3c | state +0x7b8 | state +0x7b9 | adapter |
| --- | --- | --- | --- |
| 0, 2 | 0 | 0 | calls the dispatcher |
| 4 | 1 | 0 | calls the dispatcher |
| 4 | 0 | 1 | 0xf, 0x185 |
| 3 | 0 | 1 | calls the dispatcher |
| 3 | 1 | 0 | 0xf, 0x185 |

[`gate.tsv`](gate.tsv) crosses the record bytes 0, 1, 2, 3, 4, 5, 0x80 and 0xff with the state bytes
0, 1 and 0x80 at +0x7b8 and +0x7b9 (72 runs). Bytes 0, 1 and 2 always pass (27). Byte 4 passes
exactly when +0x7b8 is nonzero (6 of 9). Bytes 3, 5, 0x80 and 0xff pass exactly when +0x7b9 is
nonzero (6 of 9 each). Every other run returns 0xf with 0x185 (15). Any nonzero state byte counts,
0x80 included.

## Who reaches the dispatcher

`verify.py` scans `.text` bytes for every rel32 `call`, `jmp` and `jcc` and every RIP-relative
`lea` that resolves to a target, and the `R_X86_64_RELATIVE` slots that hold it. The byte scan
ignores instruction boundaries, so it finds a superset of the real references.

**Correction.** Commit `a20847b348` stated that every deploy action reaches the dispatcher
through this adapter. That is wrong: #115 has three copies of the deploy stack, and the claim
holds only for the dispatcher `0x2c47660`. Review of that commit found the other two copies.

| copy | gated entry | account map | clone | dispatcher (FDE) | callers of the gated entry |
| --- | --- | --- | --- | --- | --- |
| central and MultiSig | adapter `0x29467e0` (6,160 B) | state +0x968, through `0x2a8a770` | inline (arm table `0x5fe548`) | `0x2c47660` (23,689 B) | `0x2c1c9e1` in `0x2c1c680`; MultiSig router `0x2bdbaa0` arm 68 (`0x60a360[68]` = `0x2bdca61`), call `0x2bdca84` |
| timed | wrapper `0x52563e0` (248 B) | state +0x968, through `0x4ef4480` | `0x5201f30` (6,304 B), call `0x52564ad` | `0x55b2720` (23,803 B), call `0x52564be` | timed router `0x55f99b0` arm 68 (`0x927b08[68]` = `0x55fa975`), call `0x55fa998`; `0x551e333` in `0x551dcf0` |
| recording | wrapper `0x52562e0` (248 B) | state +0x14d8, through `0x4ef4480` | `0x5201f30`, call `0x52563ad` | `0x55aca20` (23,803 B), call `0x52563be` | recording router `0x55faa80` arm 68 (`0x927c78[68]` = `0x55fba45`), call `0x55fba68`; `0x550ba73` in `0x550b430` |

- Each dispatcher copy has exactly one static reference, the call in its own gated entry. The
  three gated entries have two callers each, listed above. The clone `0x5201f30` has three: the
  two wrappers and `0x51f6beb` in `0x51f5970`, an `Action` clone that stores the result under the
  variant word 0xca (`0x51f6c02`) and calls no dispatcher.
- [`RE-010-node115-class-gated-wrappers`](../RE-010-node115-class-gated-wrappers/README.md)
  already lists both wrappers (deploy, timed and recording rows), and
  `RE-010-node115-dispatch-switches/arms.tsv` has the timed row 68 (`0x55fa975`, call
  `0x55fa998`, callee `0x52563e0`). That file has no recording switch.
- The three dispatchers share the prologue and the 0x748-byte frame and select the arm from the
  image's byte 0 through tables `0x60a7a8`, `0x92729c` and `0x926c08`. Arm 11 is +0x334 in all
  three, with the name test `cmp rcx, 0x64` and status 0x158 (`0x2c4799d`/`0x2c479a3`,
  `0x55b2a5d`/`0x55b2a63`, `0x55acd5d`/`0x55acd63`). Arm 11 passes state +0x7c0 in the direct and
  timed copies and +0x1330 in the recording copy (`0x55acd8b`). Arms 6 and 12 are +0x572/+0x4da in
  `0x2c47660` and +0x571/+0x4d9 in the copies, so the copies are not byte-identical.
- Both wrappers inline the same gate (anchors in `validation.txt`) and refuse with out +0 = 0xf,
  +0x10 = 0x185 (`0x5256497`/`0x525649d`, `0x5256397`/`0x525639d`) without calling the clone or
  the dispatcher. Run from their bytes with the lookup and the clone, both give records equal to
  this adapter's: 10/10 capture records (same dispatcher arguments, image, allocations and value
  bytes read) and 72/72 gate records (`twins.tsv`).
- So no static path reaches any of the three dispatcher copies without one of the three gates,
  and the three gates behave the same on the tested grid. Only `0x2c47660` is run against the
  action packet's `oracle.tsv`; `0x55b2720` and `0x55aca20` are not validated there.
- The callers `0x551dcf0` and `0x550b430` test a status word for 0x1a2 (`cmp word ptr [rsp +
  0x70], 0x1a2` at `0x551e2fd` and `0x550ba3d`) before their call, like `0x2c1c680` at
  `0x2c1c9b1`. Their checks are not emulated here.
- The router `0x2bdbaa0` passes the adapter the same arguments: `rsi` = Action+8 (`add r12, 8`
  at `0x2bdca61`), `rdx` = a 20-byte identity copy at `rsp`, `rdi` = `rsp+0x70` and `rcx` = R15.
  **Correction:** its body has none of `0x2c1c680`'s earlier checks, but its only static callers
  are the MultiSig caller `0x2c12690` (`0x2c129f7`), which makes the same checks first, and its
  own arm 52 (`0x2bdc843`, a nested MultiSig). Both routes give the same results on 23 raw 11
  vectors ([`RE-010-node115-deploy-route-checks`](../RE-010-node115-deploy-route-checks/README.md)). The timed and recording routers' arm 68 has the same shape
  (`0x55fa975..0x55fa998`, `0x55fba45..0x55fba68`).

## The registration gate

The registration gate in `0x2c46270` reads the same byte with another bound
(`cmp al, 2` at `0x2c4693c`). `AssetRegistration::check_creation_class` in `src/dex-registry`
models that one (bytes 0 and 1 pass), not this one, where byte 2 passes too.

## Evidence

[`validation.txt`](validation.txt) is the output of [`replay.sh`](replay.sh). It holds:

- the FDE extents and SHA-256 of the adapter (`0x29467e0..0x2947ff0`, 6,160 B), the lookup
  (`0x2a8a770..0x2a8a8df`, 367 B), the caller `0x2c1c680` (1,353 B; the same digest as
  `RE-010-node115-dispatch-admission/calls.tsv` row 68) and the serializer (3,843 B);
- the extent and digest of the router `0x2bdbaa0` (`0x2bdbaa0..0x2bdcb65`, 4,293 B);
- the extents and digests of the other two stacks and their callers: the wrappers `0x52563e0`
  and `0x52562e0` (248 B each), the lookup `0x4ef4480` (213 B), the clone `0x5201f30` (6,304 B),
  the three dispatchers (`0x2c47660` 23,689 B, `0x55b2720` and `0x55aca20` 23,803 B each), the
  timed and recording routers `0x55f99b0` and `0x55faa80` (4,297 B each), `0x551dcf0` and
  `0x550b430` (2,153 B each) and the `Action` clone `0x51f5970` (17 FDEs in all);
- 148 decoded anchors with their RIP-relative targets, 5 strings, and 12 table entries (the
  three routers' entry 68, the three dispatchers' and the clone's entry 11);
- the static references above;
- the relocation of GOT `0x64e71a8` to the lazy fallback record `0x64fd9b0`, whose dword at
  +0x40 is 3 in the file.

Lookup model: the state holds an element pointer at +0x970 and the count 1 at +0x978. The one
96-byte element has its 20-byte key at +0x48 (compared as 16 + 4 bytes) and the record at +8, so
the record's byte +0x3c is element +0x44. The lookup returns that record when the key is the
caller. It still reads the fallback record's guard word at +0x40, which the harness serves as 0.
A nonzero word (`test ecx, ecx` at `0x2a8a7d7`, `0x2a8a869` and `0x2a8a87f`) leads to the call
through GOT `0x64df9f0` at `0x2a8a8b5` with `rdi` = record +0x40. Inference: a `std` `Once`
whose completed state is 0; its initializer is not modelled.

Capture mode, 10 records (14,164 steps). Only the adapter (109 instructions) and the lookup (38)
run. Each record lists the dispatcher's arguments, the image, the `malloc` and `free` calls, the
value bytes read and the returned `rax`:

| vectors | outcome |
| --- | --- |
| `abc-one-item`, `three-items`, `name-100-items-100`, `name-101-items-101`, `gate-4-7b8`, `gate-3-7b9`, `gate-2` | `rdi=out rsi=state rdx=identity`, image +0 = 0xb, both buffers fresh `malloc`s of the lengths with the same bytes, capacities = lengths, no `free`, out untouched, `rax` = out |
| `empty-name-no-items` | the same, with both buffers the dangling 1 and no allocator call |
| `gate-4-7b9-only`, `gate-3-7b8-only` | no call; out +0 = 0xf, +0x10 = 0x185; no allocation; no value byte read; `rax` = out |

Twin mode, [`twins.tsv`](twins.tsv). For each of the timed and recording wrappers, the 10 capture
vectors and the 72-run gate grid, with the account map at the wrapper's offset (+0x968 or
+0x14d8) and the state 0x1600 bytes. Only the wrapper (55 instructions), the lookup `0x4ef4480`
(34) and the clone `0x5201f30` (81) run; 14,840 capture steps per wrapper. Every record equals
the adapter's record in `records.tsv` or `gate.tsv`, column for column.

Chain mode. Each of the 29 vectors of the action packet gives its action image to the adapter as
the value. The state is a 0xa00-byte copy of that packet's context plus the lookup model above,
keyed by the vector's caller with record byte 0. The dispatcher and the 30 bodies of that packet
run from their own bytes after the adapter. The records reproduce its `oracle.tsv` byte for byte
(SHA-256 `6629f992...7383f`, the digest in its `MANIFEST.sha256`). At `0x294767d`, every vector
passes `rdi` = out, `rsi` = state, `rdx` = the caller, and an image with tag 11, the vector's name
and items, and capacities equal to the lengths. 32 bodies run (the action packet's 30, the
adapter and the lookup); no other code runs. 235,121 steps.

## Negative controls

- **Capture, code and data:** 4 of 4 change records.
  - image tag immediate 0xb → 0xc (`0x2946bd9`): 8/10;
  - arm 11's `jmp` low byte 0x8c → 0x89 (`0x2946bdf`, target `0x294766c`, so `mov r13, rbx` runs):
    8/10, with `rdi` and `rax` = the name length;
  - item source stride 0x16 → 0x15 (`0x2946b9b`): 3/10, the three records with 2 or more items;
  - arm table `0x5fe548` entry 11 pointed at arm 14 `0x2946a93` (data override): 8/10, with image
    tag 14 and no item Vec.
- **Capacity words:** the 3 substitute words above, 3/3 in each record that reaches the call.
- **Gate grid, code:** 3 of 3 change records: the bound 3 → 2 (`0x294683d`) 3/72, byte 4 → 5
  (`0x294681e`) 8/72, and the second test's displacement 0x7b9 → 0x7b8 (`0x2946844`) 16/72.
- **Twin gates, code and layout:** for each wrapper, 4 of 4 change records: the bound 3 → 2
  (`0x5256494`, `0x5256394`) 3/72, byte 4 → 5 (`0x5256436`, `0x5256336`) 8/72, the displacement
  0x7b9 → 0x7b8 (`0x525648c`, `0x525638c`) 16/72, and the account map at the other copy's offset
  15/72 (the lookup misses and the gate reads the lazy fallback record, whose byte +0x3c is 0 in
  the file; byte 0 always passes, so the 15 refusals become calls).
- **Clone, code:** in each wrapper's capture, the clone's tag immediate 0xb → 0xc (`0x5203220`)
  8/10 and its item source stride 0x16 → 0x15 (`0x52029d3`) 3/10.
- **Rust:** the 3 mutations of `deploy_account_gate_allows` listed below fail the replay.
- **Chain, code:** the tag immediate and the `jmp` byte each change 29/29 records. With tag 12
  the dispatcher leaves raw 11's path (`ok-grant` halts at an unmodelled call to `0x2c672c0` from
  `0x2c47b7f`). With the `jmp` byte it writes its result to the name length taken as an address
  (`ok-grant` halts writing to 0x3).
- **Digest:** `verify.py` refuses an input with another digest (`replay.sh`).

## Reproduce

```sh
python3 research/work-items/RE-010-node115-set-sub-deployers-adapter/verify.py
sh research/work-items/RE-010-node115-set-sub-deployers-adapter/replay.sh
```

`verify.py` imports the action packet's `verify.py`, which imports
`RE-010-node115-sub-deployer-table-insert/verify.py`, so both re-check their FDE extents and
digests. Python 3.12.3 with capstone 5.0.7. `verify.py` takes under 5 s; `replay.sh` also builds
`dex-registry` from a scratch copy, once and for each of three mutations.

## Implementation and comparison

Arm 11 adds no raw 11 semantics: it clones the value. The chain run shows that the dispatcher
returns the same 29 records whether it starts from the hand-built image or from the adapter.
`src/dex-registry/tests/set_sub_deployers_action_emulated.rs` replays those records against
`DexRegistry::set_sub_deployers`, so that replay now holds from the adapter entry too.

`src/dex-registry/src/registry.rs` adds `DEPLOY_ACCOUNT_GATE_STATUS` (0x185) and
`deploy_account_gate_allows(record_byte, flag_7b8, flag_7b9)`: byte 4 needs `flag_7b8`; any other
byte passes below 3 or with `flag_7b9`; a flag is set when nonzero. It is not yet called from a
deploy entry, because no Rust model holds the caller's record (the `0x2a8a770` table at state
+0x970). `AssetRegistration::check_creation_class` remains the model of the registration gate
(bound 2).

`src/dex-registry/tests/deploy_account_gate_emulated.rs` replays the 72 grid records (57 calls,
15 refusals with `0xf:0x185`) and the 10 capture records. `replay.sh` builds it from a scratch
copy of the staged crate (cargo 1.95.0, `--offline --locked`) and then makes three mutations of the
gate in that copy. Each one fails the replay:

- the bound 3 lowered to 2 (`gate-2` and 3 grid records disagree);
- byte 4 reading +0x7b9;
- the other bytes reading +0x7b8.

## Results and limitations

- 10/10 capture records, 72/72 gate records and 29/29 chain records match. 4/4 capture controls,
  3/3 gate controls (bound 3 → 2 at `0x294683d`: 3/72; byte 4 → 5 at `0x294681e`: 8/72;
  +0x7b9 → +0x7b8 at `0x2946844`: 16/72), 2/2 chain controls, the digest control and 3/3 Rust
  mutations are detected. 2/2 Rust tests pass on the unmutated crate.
- Twin mode: for each of `0x52563e0` and `0x52562e0`, 10/10 capture records and 72/72 gate records
  equal the adapter's; 4/4 gate controls and 2/2 clone controls are detected. The Rust replay of
  `gate.tsv` therefore covers the three gates; it does not read `twins.tsv` itself.
- Modelled: the allocator and libc (the insert packet's models), the lookup's state (one element)
  and the fallback record's Once word as 0. The file holds 3 there; in a running node the
  initializer would have run first. The hash path and the fallback record itself are not run.
- What the record byte values mean is open. Only the 0x185 text, `Action disabled when unified
  account is active`, suggests an account mode.
- Only arm 11 is emulated. The other arms are only decoded through the sweep.
- No static path reaches any of the three dispatcher copies without its copy's gate. Code that
  computes an address at run time without a relocation or a `lea` would not show in the scan.
- The dispatcher copies `0x55b2720` and `0x55aca20` are only decoded (prologue, tables, arm 11
  anchors). They are not run, so the action packet's 29 records are not established for them.
- **Next question:** answered in
  [`RE-010-node115-deploy-route-checks`](../RE-010-node115-deploy-route-checks/README.md): the
  address set (0x120), the selection (0x158, 0x156) and the class test (0x36, 0x1a0) come before
  the adapter on the central and the MultiSig routes. Once the caller's record (state
  +0x970/+0x978) is modelled, the Rust deploy entry can call `deploy_account_gate_allows` before
  `DexRegistry::set_sub_deployers`.
