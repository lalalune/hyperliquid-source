# RE-001 #3906 · Foundation 22 · Carry consumers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bba22bb63cb4b1e39516eee1911ce640fd55de4a`. Independently authored MIT.
The question left by RE-001-node115-wide-add-carry is how the caller uses
carry. RE-001-node115-four-limb-carry identifies two more call sites.
All three leaves in src/node115-limb-add-family already have catalogue
matches (RE-002-node115-ruint-add-link and the revm interpreter census).
The no_std library has no Cargo dependencies. Its existing input_only_driver.rs
and unit fixtures use RE-004-limb-add-family-115 for leaf observations.
tests/adversarial.rs checks propagation, guards and stack reductions.
None exercises the caller decision. The probe and Cargo integration test import selected_sum.rs and link the actual lib.rs. An initial in-lib change failed make verify because RE-004 pins lib.rs. The separate module preserves the pinned source and is not a crate-root export.

## Observations

Each row starts immediately after a call returns, at offset 0xa33 in a
3,617-byte FDE. Each ends after JAE at offset 0xadd exclusive. ELF VAs.

| Start | Call | Leaf | Fall through | Taken |
|---|---|---|---|---|
| 0x2a1e783 | 0x2a1e7b7 | 0x29fc880 | 0x2a1e82d | 0x2a1e85b |
| 0x4fb8593 | 0x4fb85c7 | 0x4fb12f0 | 0x4fb863d | 0x4fb866b |
| 0x4fb93c3 | 0x4fb93f7 | 0x4fb12f0 | 0x4fb946d | 0x4fb949b |

The verifier checks actual CIE and FDE fields, decodes linearly from each
start of frame, checks all 26 instructions per slice including JNE to +0x7f
and both final successors on instruction boundaries, and binds both 49-byte
leaves by full digest. offline.log retains all three raw windows and one
representative disassembly of each repeated sequence. No masks.

Offsets below are relative to caller RSP. MOV/OR tests both qwords at
0x1a0 and 0x1a8. CMOVNE selects 0x1b0 when either is nonzero, otherwise
0x1f0. RSI points to 0x130, RDI to 0xb0. ADD and three ADCs update RSI's
four limbs low first. MOVUPS copies them without changing flags before SETB
writes the carry byte at 0xd0. CMP tests this byte. Four MOVs set all
threshold limbs to all ones without disturbing flags. JNE skips the four
reloads from 0xb0 on carry. CMP at 0x408 and three SBBs through 0x420
propagate unsigned borrow against RDX, RCX, RSI, RAX in order. JAE takes
the no-borrow edge, including equality.

## Interpretation and limits

For disjoint valid slots the scratch result wraps modulo 2^256. Only the
comparison threshold saturates. Thus MAX + 1 leaves zero in scratch and
only candidate MAX takes JAE. meets_selected_sum models scratch and the
branch. The selector as u128 and names are local interpretations. No ABI,
incoming value provenance, reachability through indirect jumps, unwind
semantics, whole caller identity or domain ownership inferred. The
comparison uses a hand-derived arbitrary precision oracle after static
operand checks. No target execution or compiler-byte claim. Three partial
caller slices, zero new registerable whole windows or gate changes.

## Evidence

Change types: non-ui
Test results: Linux AMD64, rustc 1.95.0, Capstone 5.0.7, pyelftools 0.32.
Seven tests pass. From the repository root with work/ present run

```sh
p=research/work-items/RE-001-node115-part-foundation-22-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --release --manifest-path src/node115-limb-add-family/Cargo.toml --target-dir work/f22cargo
python3 "$p/verify.py" >work/f22replay
cmp "$p/offline.log" work/f22replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: 6,010 probe rows cover zero, either selector half,
limb boundaries, signed high bits, saturation, equality and adjacent
candidates. Both the scratch value and successor agree on every row.
Runtime logs: [offline.log](offline.log) includes actual direct xrefs,
3,114 taken decisions and three rejected mutations from JAE to JB in
private copies after digest verification. Both branch destinations remain
valid in each mutation. Only the independent probe is executed.
