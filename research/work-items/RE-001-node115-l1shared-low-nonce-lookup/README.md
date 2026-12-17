# RE-001 #3914 · Nonce row lookup and initialization

Partial l1-shared result for Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6e17fc87c1`. No window registered and no gate requested.

## Observation

The nonce admission slot at 0x64e7ee8 points to the complete 313-byte
FDE at 0x3be7e80..0x3be7fb9. The
[map dossier](../RE-010-node115-nonce-map-identity/README.md) traces its
consumers. The function hashes a 20-byte address, probes the map at
tracker +0xd8 and returns a pointer to a deque at the start of the selected
64-byte row. On a miss, the stores at 0x3be7f3a, 0x3be7f42 and 0x3be7f4e
initialize capacity zero, the aligned dangling value eight and two zero
words for head and length. The insert call comes afterwards. Admission can
subsequently reject a nonce and leave this empty row for
[the maintenance pass](../RE-001-node115-l1shared-low-nonce-sweep/README.md).

## Hash input correction

The lookup in d2d0f05dba used a derived array Hash. That added an eight-byte
length prefix and changed the hash used for bucket selection even though the caller matched
outside relocations. The [nonce admission model](../action-wire-nonce-admission-115/README.md)
feeds the 20 address bytes directly to SipHash-1-3. The probe now writes
exactly those bytes. The Rust test checks all-zero, ascending and all-ones
addresses with zero SipHash keys against the independent
`tools/action_wire_nonce_admission_115.py::siphash13` function and retains
the prefixed results as negative controls. For the ascending input the
raw result is 0x639e355ae68c0100 and the prefixed result is 0xb8892d44e23ef4c1.
The check concerns the input contract at the lookup boundary only.
No hash helper window is included.

## Reconstruction and counterexample

The independent probe uses IndexMap::entry and or_default on a NonceSet
newtype with derived Default. The preceding 216 bytes stand for the earlier
maps. Additional callers keep the hasher, table find and insert out of line.
Four codegen units is a harness choice. The original source grouping and CGU
count remain unknown.

In the original derived-hash experiment with the bare VecDeque value,
the probe had the right 313-byte extent but only 268 of 285 unmasked bytes
equal. It stored the two zeros before the dangling value, changing offsets
194..210 inclusive. A derived Default on the wrapper reproduces the store
order and all 285 unmasked bytes. This establishes a compatible initialization
sequence. The type name and source spelling remain inferences.

The byte comparator excludes seven four-byte fields from the probe's
.rela.text. It reports 286 raw equal bytes. The destination checks are
separate and **fail the literal equality requirement**.

| Offsets | Kind | Target |
| --- | --- | --- |
| 37, 111, 229 | PLT32 | Hash 0x4717440, find 0x3ee6e80, insert 0x3ec72b0 |
| 284, 300 | PC32 | Location at 0x6493b60 |
| 293, 309 | GOTPCREL | Bounds check via 0x64df620 to 0x1680cbf |

The two references to the panic Location agree on src/map/core/entry.rs
line 202 column 26. The full embedded filename bytes differ in the two
ELFs. The verifier retains this counterexample and refuses to silently
accept a changed result. Helper checks cover only call boundaries. The
compiled insert helper spans 1,036 bytes while the target spans 1,041.
At 0x3ec738c and 0x3ec75ef the insert helper calls via GOT slots
0x64e6290 and 0x64e6288, resolving to 0x3ee0ed0 and 0x43bbb80. The
corresponding probe calls to reserve_rehash and grow_one are direct.
These instruction forms differ outside any displacement mask. The next
question is whether upstream users of the same bucket type make both
helpers external. Neither the helper nor the lookup receives identity credit.

## Replay

From the repository root with rustc 1.95.0 and the in-tree vendored crates

```sh
p=research/work-items/RE-001-node115-l1shared-low-nonce-lookup
python3 -B "$p/verify.py"
python3 -B -m unittest discover -s tests -p test_l1shared_low_nonce_lookup_115.py -v
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/lookup-test" cargo +1.95.0 test --offline --locked --manifest-path "$p/probe/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script uses the preceding nonce sweep packet's static ELF reader,
checks two fresh offline builds with identical linked .text and compares
both sets of operands. It records both raw bodies, source digests and
comparison details with `--write`. The 633 negative controls change one
bit per byte on each side and invalidate each field kind. Only the probe
unit tests run code. They cover creation on a miss, preservation of a
maximum nonce on a hit and stable indices for two different addresses.
