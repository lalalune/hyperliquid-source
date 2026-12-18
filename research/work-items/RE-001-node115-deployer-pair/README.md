# RE-001 #3929 · Hip3Deployer and OutcomeDeployer share a nested reader

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference sources at `19867c072255e95a838f735d3df8da4567577522` plus
[the seven-component packet](../RE-001-node115-seven-component-closure/README.md).
All addresses are ELF VAs. Static work only. No gate request.

## Evidence

The earlier Hip3Deployer(Address) probe yielded 989 bytes for each
1,008-byte helper. Each helper has another caller. All three pass a length
of 15 in ECX and the string OutcomeDeployer in RDX. The DEX shims instead
pass 12 and Hip3Deployer. See [census.json](census.json) for raw call sites,
compiled symbol names, target extents, field offsets, resolved destinations,
hashes, differing byte indices and interpreted unwind rows.

| DEX shim | Other caller and call site | Shared helper | Hex reader | Signed tag visitor | Expected method |
| --- | --- | --- | --- | --- | --- |
| 0x2bc3310 | 0x27ad260 + 0x154 | 0x17bf880 | 0x1a03ff0 | 0x23956c0 | 0x2420880 |
| 0x449fd20 | 0x373f550 + 0x155 | 0x2f59670 | 0x32e36c0 | 0x41e08c0 | 0x4229310 |
| 0x549e040 | 0x597c960 + 0x144 | 0x47b46f0 | 0x4981a70 | 0x57bab40 | 0x57d1b50 |

The normal path passes a 20-byte buffer to the first call. The extension
path depends on the 10-byte name _ExtStruct. Neither observed name can take
that path. Its error code nevertheless distinguishes the nested layout.
The second call uses a signed byte. Its relocated Expected vtable has null
drop, size zero, alignment one and a method at +24. Each method loads
exactly 20 bytes of text, `tuple struct Address`. These facts and the
OutcomeDeployer(User) type in the existing L1Map harness motivated the
one-field change in a private copy of each DEX probe. The intervening User
type is an inference. An equivalent wrapper could produce the same code.

## Implementation and comparison

With Hip3Deployer(User), both batch 9 builds agree. All three DEX shims
match 9/9 unmasked (9 raw each), helpers match 984/984 (986, 985, 986 raw)
and visit_i8 bodies match 94/94 (95, 95, 96 raw). The nine interpreted
CFA programs and extents agree after removing the PC base as in frames.py.
Only recorded 4-byte object relocations are masked. Each helper uses two
PLT32 and four PC32 fields with addend -4. The three references to the
same error object agree on both trailing words and all 27 message bytes.
All 18 signed jump-table offsets resolve to the compiled label offsets
inside each helper. A one-byte shift, an interior entry, a shifted string,
misaligned method slots and selected bit flips at both sides of relocation
boundaries are negative controls. The old 989-byte helper remains a control.

The separate foundation harness reproduces the registered 1,386-byte
L1Map visit_map at 0x27ad260 (1,307 raw) and its OutcomeDeployer call at
+0x154. Its helper has the same object bytes and resolves the same six
operands as the nested DEX probe. The other two 1,370-byte map callers
are supported by the literal and call only. The outer 11,959-byte
Hip3Schema copies still qualify. A fresh middle build still gives 13,012
against 12,255 at 0x339a0a0. Its archived comparison is retained.

The three shims are already in the proposed DEX denominator of 614.
The three shared rmp-serde specializations belong with dependencies.
This changes no proposed count. The registration set takes only the low
shim (DEX) and low helper (vendored-crates). Their peers have distinct
operand destinations, so a single source cannot earn all three credits.
The visitors and lower map caller already have registry records. Applying
these two representatives alone to the earlier snapshot takes DEX from
12 to 11 unregistered proposals. [update.json](update.json) rolls the seven proposals forward to the
catalogue at e10c6b58c6. It checks that every old registration survived,
retains earlier ownership inferences and includes every new exact first-party
entry in scope. It does not infer new owners from changed referrer sets.
Four earlier additions are now compared (two staking and two L1). Six
new staking members have their referrers in update.json and outbound
edges in [xrefs.tsv](xrefs.tsv), using the original packet's notation.

| Set including this pair | Proposed | Raw | Relocation only | Open |
| --- | ---: | ---: | ---: | ---: |
| bridge | 348 | 144 | 189 | 15 |
| evm | 564 | 168 | 291 | 105 |
| staking | 730 | 335 | 353 | 42 |
| dex-registry | 614 | 180 | 423 | 11 |
| l1-shared | 607 | 49 | 506 | 52 |
| info-api | 519 | 96 | 413 | 10 |
| evm-rpc | 161 | 10 | 130 | 21 |

This is a disjoint set of 3,543 candidates (982 raw, 2,305 relocation
only and 256 open). The frozen upstream snapshot alone has 257 open.
The original packet's limits on coverage, ownership and comparison
quality still apply.

## Reproduce

From the repository root on Linux x86-64, with rustc 1.95.0, Python 3.12,
pyelftools 0.33 and binutils 2.42. Each build uses four jobs. Use fresh
work directories for builds. The foundation harness allows unresolved
allocator references. Only objects and static symbol and unwind dumps
are used. No executable is started.

```sh
p=research/work-items/RE-001-node115-deployer-pair
export CARGO_TARGET_DIR="$PWD/work/outcome-a"
export RUSTFLAGS='-C link-arg=-Wl,--unresolved-symbols=ignore-all -C save-temps -C symbol-mangling-version=v0'
(cd research/work-items/RE-001-node115-foundation-l1-map-serde-visitors/harness &&
 cargo +1.95.0 build --release --locked --offline -j4 --target x86_64-unknown-linux-gnu)
bash "$p/build.sh" a 9
bash "$p/build.sh" b 9
bash "$p/build.sh" mid 12
python3 -B "$p/compare.py"
python3 -B "$p/update.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Use compare.py --write to regenerate the records. Registration uses the
same census.py --packet "$p" with --register, followed by make catalogue.
Registration does not establish linked identity. Branches below visit_i8,
the full vtable graph, exception data, the production crate graph and
unwind encoding remain open. The nested DEX build gives 2,083 bytes for
the hex reader at 0x1a03ff0 against 2,078 in the target. Next isolate
that difference and the middle caller's import decisions.
