# RE-005 #3907 · Node #115 second deque size pass

Linux AMD64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base 9ec5f780ecdb112366fdb99e1096568d990782c7. Static, non-UI.
Only this packet changes. No captured executable is run.

## Candidate for coordinator review

The whole-serialization packet listed 0x24e8860 as missing. The candidate
is the **second deque size encoder**, 0x24e8860..0x24e8a78, FDE 0xd1b2d4,
536 bytes. Use the sink build of measure_second, generic vendored treatment
consistent with 0x24e82a0. Unlinked Rust differs at 17 bytes. All 516 bytes
outside five four-byte relocations agree, and 536/536 agree with observed
placements. No instruction masking. This is one new relocation-qualified
candidate. The other five comparisons repeat existing windows.

| Rust section or role | VA | size | sink placed differences | default placed differences |
|---|---|---:|---:|---:|
| measure_second | 0x24e8860 | 536 | 0 | 9 |
| measure_first | 0x24e82a0 | 530 | 9 | 0 |
| composite | 0x2702730 | 205 | 0 | 0 |
| write_record | 0x2702610 | 278 | 0 | 0 |
| four limbs | 0x2788050 | 151 | 0 | 0 |
| ordered u64 | 0x29360e0 | 155 | 0 | 0 |

## Observations and interpretation

The size caller in CGU 3 adds 32 then tests two niches at record offsets
0 and 32. Its calls at 0x270277f and 0x27027d1 select CGU 2's first and
second loops. The writer copies 32 bytes from +64 before equivalent
dispatch at 0x2702689 and 0x27026e2. Starting from the first size loop,
successive FDE ends aligned up to 16 give both writer deque starts and
then 0x24e8860. This local prediction uses the two writer extents independently
of the size caller's last call. The verifier also checks both alternate
tree paths. Both size trees call the same length and limb helpers as
the two size loops. Both writer loops and their shared tree reach
0x2935e30, 0x2787fd0 and 0x2cd80f0 in order.

The second loop reads length at +24 and passes it with order zero to
CGU 0's 0x29360e0. It walks two spans in 96-byte steps, charges 20,
copies 32-byte groups from +24 and +56 and forms a reference at +88.
Its two calls to 0x2788050 each measure four u64s through 0x29360e0.
One trailing byte is charged on success. Result tag 8 continues the loop.
The Rust interpretation uses an address and signature with two limb arrays
and a byte. These names and source-level container types are inferred.
The ordered helper charges 1, 3, 5 or 9 bytes at 251, 2^16 and 2^32
boundaries. Writer and tree boundary stubs distinguish calls only.
Their bodies, error variant meanings and application semantics are open.

The MIT size-frontier-wave1 and block-record-writers harnesses under
RE-005-node115-serialization supplied the trait, writer and layout models.
The signed-deque-encoders packet motivated the equivalent iterator adaptors.
This build integrates both dispatch paths and implements the ordered
varint widths and limb loop in place of size stubs. Taking function
addresses preserves external return conventions. Without that retention
the limb body lost the return register move (148 bytes). Four CGUs gave
a 267-byte writer in the integrated experiment. The six-CGU default
leaves the cursor advance before the counter increment at +407 in the
second loop. LLVM's standard extra sink pass moves it after the store,
but reverses the match for the first loop at +406. The verifier checks
both losing instruction sequences and exact difference sets. Neither
profile matches all six together. Original build flags remain unknown.

## Evidence

From repository root with rustc +1.95.0, Python, Capstone, pyelftools
and work/index/node-115-fde.tsv available, run

```sh
p=research/work-items/RE-005-node115-resolve-serialization-24e8860-proof
bash "$p/rebuild.sh" >work/deque-replay.log
diff -u "$p/offline.log" work/deque-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

offline.log includes unplaced hex, hashes and every object symbol,
offset, ELF kind, addend and binding. PLT32 (4), PC32 (2) and GOTPCREL
(9, slot) use S+A-P. Bindings are target grounded. One compiler location
symbol corresponds to two distinct target records with identical path,
line and column. Replay checks both dynamic references and the overflow
slot independently. No global single-symbol placement or independent
linker layout is claimed. Frame comparison checks length and bytes from
+12 including range, augmentation and CFI. Target CIE reference and start
are parsed separately. No CIE identity claim. Six single-bit mutations
per profile after authentication test call operands, cursor/counter code
and metadata. Gate status, full module coverage and transitive data
identity remain open.
