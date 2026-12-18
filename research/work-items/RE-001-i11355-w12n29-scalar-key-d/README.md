# RE-001 #11355 / #3929: scalar key `d` is not a vault commission copy

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `07fa984dcc0d5e150df2c7fcfcd834218d74f07c` (coordinator/w12 snapshot).
Component allocation: vaults copy-candidate review; candidate ownership unresolved.
New source and evidence: MIT. Only this new packet changes. No coverage or gate credit.

## Question and selection

Does the uncovered complete 99-byte FDE `0x391ac90..0x391acf3` copy the
registered vault borrowed `leader_commission` wrapper `0x44f9110..0x44f9173`?
**No.** It writes key `d`, not `leader_commission`, and passes length 1, not 17.
The key-emitting path is a decisive observable call-boundary counterexample.
It is a looser shape candidate, not a missed strict-relocation-only match.

`select.py` checks complete-FDE registry leads allocated to vaults or whose label
contains collateral. A cumulative maximum of interval ends excludes overlap with
any aligned node115 window. On this snapshot there are no remaining strict
candidates in that search; the bounded loose search (26–499 bytes, zeroing immediate
and displacement fields solely for discovery) yields six addresses. The 99-byte
candidate is the smallest. Neither candidate nor its two caller starts appeared
in existing packet README/Python searches or the function-owner records examined.
No prior worker-29 target or reserved address is revisited. `selection.log` records
the search; this is not a completeness claim about other shapes or whole modules.
`registry-subset.json` pins the exact one registry lead, not the changing registry.

## Observations

All addresses are ELF virtual addresses; no inferred rebasing. `observations.json`
contains every instruction and byte of both complete FDEs, all operand fields,
exact length-delimited key objects, complete raw CIE/FDE records and caller slices.
Both decode through a final `ret`. Their only external transfers are the three
listed direct transfers; no indirect call, jump table, TLS operand or vtable is
used in either body.

| Field offset | Candidate referent | Vault referent | Result |
| --- | --- | --- | --- |
| +6, rel32 conditional tail | `0x4199450` | `0x4199450` | identical helper |
| +17, RIP-relative LEA | `0x7a0460`, `d`, 1 byte | `0x7d07d4`, `leader_commission`, 17 bytes | unequal data |
| +44, rel32 call | `0x41c6110` | `0x41c6110` | identical helper |
| +73, rel32 conditional tail | `0x4199450` | `0x4199450` | identical helper |

After zeroing only those four 4-byte operand fields, the sole remaining byte
difference is +22: the low byte of `mov edx, length` (1 versus 17). All other
immediates, memory displacements, register operands and opcodes compare unchanged.
No equivalence mask excuses that length difference. The ELF dynamic relocation
table has no relocations overlapping these bodies or these exact key slices, and
no addend naming the candidate. That last check is not a proof that every possible
address-taken reference was found. Key bytes are sliced by the actual passed
lengths, never by a guessed adjacent object boundary.

The CIEs are identical, 24 bytes, version 1, augmentation `zR`, code alignment 1,
data alignment -8, return register 16, pointer encoding 0x1b. Both 44-byte FDEs
have extent 99 and empty augmentation; no LSDA or personality is specified.
The entire FDE bytes match after masking **only +4..+11**, the CIE-distance and
PC-relative function-start fields. The encoded lengths and all CFI instructions
remain unmasked. CFA is rsp+8 initially; at relative PCs 12, 13, 14 it becomes
rsp+16, +24, +32 with rbx at CFA-24 and r14 at CFA-16; at PCs 68, 69, 71 it becomes
+24, +16, +8, restoring the saved registers. This agrees with pushes and pops.
CFI equality does not rescue unequal key semantics.

Direct-call discovery found two callers, `0x39195a0..0x39199ed` and
`0x391a840..0x391ac8d`, with calls at `0x3919866` and `0x391ab06`. Focused complete
caller decoding confirms both calls. Each loads xmm0 from `[r15+16]` before the
call. Their complete-body hashes and focused load/call bytes are pinned. No
concrete type or vault ownership is inferred from those callers or address proximity.

## Independently authored Rust and bounded behavior

`wrapper.rs` implements the complete wrapper decision logic and output stores,
with external helper declarations. It does not copy any target bytes into code.
The explicit pointer ABI and helper-pair representation are an independently
chosen model of the observed registers, not recovered original Rust types.

For valid pointers to a 12-byte serializer prefix and a writable 24-byte output,
with helper callbacks obeying the modeled ABI:

- Byte `[state+11] == 0` tails directly to the scalar writer, preserving f64 bits.
- Otherwise call the key writer with `d` and length 1, preserving the output
  pointer, state pointer and xmm0 across the call.
- Helper return rax == 2 tails to the scalar writer. Any other rax writes
  `[1<<63, rax, rdx]` to output. The wrapper does not read or dereference the payload.

The no-argument replay reads the authenticated ELF and runs a fail-closed
instruction interpreter over the **actual 99 bytes**. It models the two external
helpers as callbacks, clobbers caller-saved registers, and checks restored stack
and callee-saved registers. The Rust driver uses corresponding stubs and output
canaries. It checks all 256 flag bytes; tags 0, 1, 2, 3, high-bit and u64::MAX;
zero/max payloads; and ten floating bit patterns including signed zero, infinity,
subnormal, quiet/signaling NaNs and all-one bits: 30,720 cases per build.
The input source is copied to two absolute build paths. Both object bodies agree.
A Rust mutation changing success tag 2 to 3 must disagree (10,200 cases).
Whole-body byte flips, exact key-byte flips, every raw CIE/FDE byte flip and
truncation are rejected by the pinned-snapshot validation (285 controls).
These integrity controls do not claim arbitrary semantic-equivalence detection.

**Rebuild mismatch retained:** the independently compiled Rust body is 104 bytes,
not 99. `offline.log` records its unplaced bytes, ELF relocation rows, unwind
section and body digest. It uses indirect GOT helper calls and different branch/
prologue placement. It is not a byte-identical reconstruction and cannot be
registered as a matched window. No normalization, truncation or transplantation
is used to hide that mismatch. Helpers remain external, not reconstructed here.

## Reproduce

From repository root, Linux x86-64, with installed offline Rust 1.95.0,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33 (`tools.log`):

```sh
p=research/work-items/RE-001-i11355-w12n29-scalar-key-d
PYTHONDONTWRITEBYTECODE=1 python3 "$p/select.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$p/replay.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$p/isolated.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`replay.py` needs no arguments or historical git objects. Its source-build flags
are `rustc +1.95.0 --edition=2024 --crate-type lib --emit=obj -C opt-level=3
-C panic=abort -C relocation-model=pic`. The separate driver is compiled with
edition 2024 and opt-level 3. Only that independently built driver is executed.
Temporary files live under this packet and are automatically removed. The
isolated replay requires only this packet's replay/source/observation/registry
subset files plus the authenticated artifact at `artifacts/node/115/hl-node`.
`path-replay.log` records two distinct isolated roots. The artifact is only read.

## Evidence and limitations

Test results: `make doctor verify`, focused replay, both isolated replays,
`make reproduce`, and `git diff --check` passed. `timeout 240 make test`
returned 124 during module 43 of 3277; the full suite is incomplete, not passed. `make catalogue-check` failed on pre-existing stale
`research/catalogue/byte-coverage.json` (unchanged here). See `offline.log`,
`path-replay.log`, `reproduce.log`,
`catalogue-check.log`, `test.log`, and `verification.log` for exact outcomes.
Proof of change: a previously uncovered, precisely identified candidate is
excluded from exact vault-wrapper copying by both the length operand and actual
key data, with full CFI checks and a bounded Rust implementation.
Runtime logs: offline reconstruction checks only; captured node/visor execution
was neither requested nor performed. The first replay exposed and corrected a
signed-immediate modeling error (movabs must store its 64-bit value).

Helper semantics, concrete type/owner, original Rust ABI/types, full data layout,
and whole-ELF equivalence remain unresolved. The interpreter and Rust share
explicit helper contracts; caller-saved registers at return are outside the Rust contract
(the target restores xmm0 even on its error path). Passing these tests proves only the wrapper behavior
under those contracts, not serialization output of the whole node. Identical
helper addresses close the pair's referent comparison without establishing a
source reconstruction of those helpers. No protocol, networking or signing work.
Next: identify the two caller types from their own validated data/type evidence,
then explain the compiler's conditional-tail layout before seeking a byte match.
