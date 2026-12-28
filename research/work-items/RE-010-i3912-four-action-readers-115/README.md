# RE-010 #3912 · Four typed action readers

Action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 41978f34e95, synchronized through d8537d1a340. Static ELF comparison
and independent offline builds. No captured execution or gate change.

## Which four holds remained after the buffered reader comparison?

[The earlier work](../RE-010-i3912-nested-action-readers-115/) resolved
18 of the 22 library entries awaiting type decisions. For the other four,
[verify.py](verify.py) checks the R1 probable assignments in
[answers.tsv](../RE-001-node115-ownership-rules/answers.tsv) against
the compiler referents, type-specific data, and #115 unwind ranges.

| Address | Length | Fields | Evidence |
| --- | ---: | ---: | --- |
| 0x38a0bb0 | 474 | 8 | JSON list passes SetSubDeployerInput, variant, user, allowed and calls 0x404a470 through the operand at +230 |
| 0x39a25e0 | 6,956 | 147 | Buffered JSON VoteGlobalVaultModification with all nine fields v, n, d, c, l, a, w, p, s |
| 0x3f95240 | 1,975 | 61 | JSON struct variant GossipPriorityGasAuctionChange::EnableAndRestart with n and p |
| 0x404a470 | 2,783 | 62 | Direct JSON SetSubDeployerInput with the three fields passed by the list |

All four have equal CIE, FDE and LSDA records and reproduce the original
unlinked code and relocation layouts. 11,156 bytes agree unplaced, 11,076
are fixed. Computing the PC-relative fields from the decoded addresses
with the recorded addends gives 12,188 matching bytes. The list had
already been partially placed under Foundation. The prior windows remain
under prior_candidate and the owner history retains their original labels.
No first-party owner is inferred from a registry label.

The [offline result](offline.log) counts 39 byte operands, 45 objects,
47 nested slices, 17 methods and 88 jump slots. Of 188 function references,
142 agree on fixed code and unwind, 15 differ in extent, 24 reference the
allocator slot and seven the unwind PLT. Helpers receive no new credit.
The permission type behind the generic list, complete helper identity
and final program placement remain open.

## Reproduction

From the repository root on Linux x86-64 with Python, Capstone and Rust 1.95.0,
choose a new directory for the probe outputs.

```sh
p=research/work-items/RE-010-i3912-four-action-readers-115
python3 -B "$p/verify.py"
bash "$p/build.sh" work/readers3912/rebuild-four
python3 -B "$p/trading.py" work/readers3912/rebuild-four
python3 -B "$p/verify.py" work/readers3912/rebuild-four
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

[build.sh](build.sh) stages an offline copy of the wave 2 harness. Its old
lock lacks the current model's bytes dependency. Offline resolution adds
vendored bytes 1.11.1 in the temporary tree. The original direct binary
also imports absent Json and MessagePack aliases. The containers_all
binary supplies the struct variant at four codegen units.
The buffered build uses the [vault field types](../RE-010-i3925-vault-modification-readers/)
and import limit 260. [trading.py](trading.py) selects the second band of
the [trading-state probe](../RE-010-alt-trading-state-json-decoders/).
The first band yielded the list alone. These are experimental compiler
settings. The probe executables are not needed.

With serde_json 1.0.154 the direct readers had equal fixed code but
src/read.rs line 597 at +1804 and +2601. Vendored 1.0.152 with source
path remapping gives line 570 column 9 at both, as in #115. The verifier
detects the two line changes, a changed user key and a substituted helper
while retaining the original instructions. It also changes each of the
278 relocation addends separately and requires a mismatch. Recreate
objects.json.xz and placed.bin with `verify.py --write BUILD_DIRECTORY`.

Two builds produced identical placed bodies and target unwind checks.
The unlinked records differed in compiler symbol hashes, v0 crate
disambiguators, LLVM suffixes, a local exception table number and the
CIE distance at bytes 4 and 5 of the restart reader's FDE. The repeat
check compares each build with #115 first, including the filled FDE.
For the additional comparison between builds it disregards those
compiler-local names and the four-byte CIE distance field. No code bytes
or helper body checks are dropped. The archived first record is unmodified.
