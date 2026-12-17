# RE-010 #3920: annotation lookup ownership across two state layouts

Component: dex-registry. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; no captured execution or emulation.
Base: `c3dd7eb47336a687529a8928bb92d4ce13fea0d6`.
Fetched main: `a3b36188d87ce1d2586de20425b261b58850664f`.
All authored files are in this new packet. No source, registry, prior packet or gate edits.

## Missing proof and overlap

The prior worker packet proved the name/symbol lookup's pointer-valued return.
The annotation packet recovered the `0x2c47660` dispatcher and its parallel
annotation store. The adapter packet explicitly excluded behavioral validation
of the two other dispatcher bodies, `0x55aca20` and `0x55b2720`. The
clearinghouses identity packet listed their symbol lookup references but did
not trace their returned pointer into the metadata consumer.

This packet resolves that connection in both copies: the registry receiver,
row pointer, scalar result replacing that pointer, parallel-store receiver,
element projection, and unchanged global key. It does not repeat the known
lookup, drop-glue or annotation validator implementations. Existing drop and
Display packets were checked and excluded as overlapping targets. The seed
catalogue has no inferred reference-address seeds. The fetched main diff
introduced no changes to these relevant packets or this new path.

## Observations

Addresses are original ELF VAs, with file offsets and actual FDE/CIE addresses
in `observations.json`. Six complete FDEs are authenticated and decoded;
the caller proof covers only the selected paths, not their whole bodies.

| Role | Complete FDE, exclusive end |
| --- | --- |
| Recording-state dispatcher (name inferred from adapter) | 0x55aca20..0x55b271b |
| Timed-state dispatcher (name inferred from adapter) | 0x55b2720..0x55b841b |
| Symbol prefix wrapper | 0x446aef0..0x446af68 |
| Name-to-registry-row lookup | 0x446af70..0x446b06e |
| Name-to-global-asset helper | 0x421a8b0..0x421a9cc |
| Parallel vector checked accessor | 0x42017d0..0x4201841 |

The caller slices are `0x55ae257..0x55ae2fc`,
`0x55b05b8..0x55b0620`, and `0x55b094c..0x55b0aa2`.
The other copy's corresponding slices are each +0x5d00.
`contracts.tsv` retains selected original instruction bytes, including branch
destinations. Full-body hashes bind the intervening instructions too.
The verifier checks register writes throughout the intervening selected blocks.

| Projection | First copy | Second copy |
| --- | --- | --- |
| Registry Vec receiver relative to state | +0x1330 | +0x7c0 |
| Symbol call instruction start | 0x55ae285 | 0x55b3f85 |
| Full-coin asset call | 0x55ae2cc | 0x55b3fcc |
| Replace row pointer with global asset | 0x55b05b8 | 0x55b62b8 |
| Parallel Vec receiver relative to state | +0x4630 | +0x3ac0 |
| Parallel accessor call | 0x55b0a83 | 0x55b6783 |
| Map lookup call | 0x55b0a9d | 0x55b679d |

1. A coin length over 100 branches away before lookup. The prefix wrapper is
   reached through slot 0x64e7c60, whose RELATIVE addend is 0x446aef0. It
   tail-forwards to 0x446af70 through slot 0x64e6a68. The earlier identity
   packet's 0x55ae287/0x55b3f87 references are displacement locations,
   **not instruction starts**; the starts are two bytes earlier.
2. The caller accepts tag 0x1a2, loads the row pointer from stack +0xf8 into
   r15, and passes it in rcx to slot 0x64e69b8 -> 0x421a8b0. The string
   arguments are the original full coin, not the prefix slice. Both lookups
   use the same stack result buffer at +0xf0.
3. After the second success tag, r15 still denotes the original registry row.
   Its +0x378 word is compared with 0x8000000000000000; equality selects
   error 0x156. Only the other branch reaches the reload from stack +0xf8.
   This reload changes r15's meaning to the global asset scalar returned by
   the second helper. Treating r15 as one pointer throughout this path gives
   an incorrect ownership/field map.
4. The second helper's success projection is checked against its instructions:
   10000 * row[+0x50] plus the matching name-table index, with overflow
   branches. The helper's established scan semantics are reused from
   RE-007-node115-asset-name-lookup; no new full-helper credit.
5. After successful payload validation (slot 0x64e7c70 -> 0x3be2390), the
   caller passes the appropriate parallel Vec receiver and asset / 10000 to
   slot 0x64e6b10 -> 0x42017d0. The accessor requires index < Vec length,
   selects base + index * 0x200, and otherwise builds error 0x156 on its
   panic path. The caller adds 0x1e0 to the returned element address, passes
   that as rsi to 0x4dcab10, and passes the **unchanged global asset** as rdx.
   The registry's 0x510-byte row is not the annotation store's 0x200-byte row.

No allocation, free, or registry-row copy occurs in these caller projection
blocks. This establishes address provenance there, not Rust borrow lifetimes,
whole-dispatcher memory ownership or absence of callee side effects.

## Arithmetic proof and boundary controls

The instruction sequence computes the high half of an unsigned 128-bit product
by 0x346dc5d63886594b, then shifts right 11: total product shift 75.
The replay proves equality to floor(asset / 10000) over **all u64 values**.
For asset = 10000*q+r, it checks the nonnegative rounding error at the minimum
and maximum admissible q for each of the 10,000 residues r. Monotonicity then
bounds every intermediate q. This is an exact integer proof, not random testing.

Explicit boundaries cover 0, 1, 9999, 10000, 10001, 19999, 20000 and u64::MAX.
A separate association control shows why the local-index invariant matters:
PDI 3 with local index 9999 projects to slot 3, but index 10000 projects to
slot 4. Thus this packet does **not** infer that the selected parallel slot
always equals the original registry row's PDI without a local-index <10000
invariant. The caller's division and vector bound alone do not establish it.

## Reproduce and evidence

From the remote repository root:

```sh
make -j2 doctor verify > work/worker37-followup/doctor-verify.log 2>&1
make -j2 reproduce > work/worker37-followup/reproduce.log 2>&1
python3 -B research/work-items/RE-010-i3920-dex-registry-ownership-annotation-state-projection/replay.py
(cd research/work-items/RE-010-i3920-dex-registry-ownership-annotation-state-projection && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7, x86-64 Intel syntax, repository ELF/FDE readers.
`--write` regenerates compact raw contracts and observations; default mode
requires exact equality. No masks or normalization are applied.
Nine RIP-relative edges are resolved through symbol-zero R_X86_64_RELATIVE
records. The direct map lookup target is independently pinned in both callers.
No Rust implementation, compiler comparison or whole-function identity is claimed.

Sixteen negative controls reject instruction/receiver/field/tag/register/edge
mutations, an altered FDE extent, a whole-file digest mutation, and three
incorrect division parameters. Instruction controls run below the digest guard.
The +1 multiplier is deliberately not used as a negative: neighboring constants
can implement the same division on a bounded domain.

`verification.log` records focused results and baseline check summaries.
The initial controller heredoc write failed with `no space left on device`
before reaching the remote checkout; a single-quoted ./run command resolved
that transport issue. One exploratory objdump request had a reversed stop/start
range and failed; corrected focused ranges and full-FDE decoding succeeded.

## Assumptions, remaining gaps and next question

Observation: concrete instructions, FDEs, relocations, value projections and
integer proof. Inference: annotation/map and recording/timed role names from
the existing independently tested annotation and adapter packets.

The proof is conditioned on reaching these branches and ordinary helper
returns, with valid memory and System V nonvolatile-register preservation.
It does not prove admission to the annotation arm, exceptional cleanup,
the body of 0x4dcab10, Rust carrier spelling, or original module ownership.
Caller helper/data closure remains partial; whole-ELF identity is unmeasured.
All gates remain unchanged.

Next: prove the local asset-index bound and registry/parallel-vector slot
consistency across registration/removal, then extend the existing annotation
oracle to these two concrete state layouts.
