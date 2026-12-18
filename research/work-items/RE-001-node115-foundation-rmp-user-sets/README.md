# RE-001 #3906 · MessagePack L1Map visitors sharing User set cleanup

Foundation, Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 098e03b3b44f3bf5fe2be002354e5fa9f6675370. Static only.
The foundation-owner-evidence functions.tsv classified these as map readers
by the duplicate-key path. Can the same set iterator explain the cleanup
in both sub-deployer visitors and the multisig visitor? How many HIP-3
action variants do the 17 strings represent?

## Evidence

Half-open ELF virtual addresses from .eh_frame. Call sites in the third
column are decoded from the indicated caller's FDE start. The rows are
inferred Rust types. Each visitor has its own compiled STT_FUNC.

| Visitor | Caller | Site | Key, value | Bytes | Raw equal | Equal outside fields |
|---|---|---|---|---:|---:|---:|
| 0x374c9f0..0x374cf77 | 0x31fcd00 | 0x31fce35 | User, MultiSigSigners | 1415 | 1339 | 1335/1335 |
| 0x375e760..0x375ebbf | 0x3347ed0 | 0x3348005 | OutcomeSubDeployerActionVariant, BTreeSet<User> | 1119 | 1043 | 1039/1039 |
| 0x3760a20..0x3760e7f | 0x31205b0 | 0x31206e5 | Hip3SubDeployerActionVariant, BTreeSet<User> | 1119 | 1043 | 1039/1039 |

Only the HIP-3 visitor is registered here (1,043 raw, 1,039 outside
20 fields). Main f422003633 already covers the first two visitors as
node115-json-nbr-374c9f0 and node115-json-nbr-375e760. They remain
independent controls in the unregistered array of census.json.

The first calls 0x2f660a0 with User, then 0x33a5080. This value reader
references authorizedUsers and threshold, and calls 0x325ec80 at +0x2de
and +0x8d7. Both sub-deployer visitors call that same reader at +0xf9.
The three cleanup loops call 0x39094e0 (IntoIter::dying_next) and use
0x3935f50 on unwind. Both helper bodies qualify independently in this build.
The ceilings of 18,724 and 32,768 rows are floor(1 MiB / stride).
Growth helpers 0x43bbe90 and 0x43bbe20 set strides 56 and 32. Zero counts
skip allocation at +0x31 and +0x2b respectively. The ceiling limits initial
capacity. All three visitors refer to duplicate key at 0x79dce8.

The two equal-length visitors differ at three unmasked bytes. At +0xbb
and +0xc1 they pass different name lengths and table counts. At +0x167
the sentinel is 5 for Outcome and 23 for HIP-3. The names at 0x7bb494
and 0x7d2a71 and the five and seventeen pointer/length pairs at 0x6476260
and 0x648a7b8 agree with the two compiled derives, including order.
The HIP-3 decoder 0x2f38840 reaches 0x444ad70, then 0x3098250, then
0x444f660. The length dispatch at 0x7cd118 selects +0x96 for 15 bytes
and +0x17e for 11. After testing setFeeRecipient and haltTrading, the
fallthroughs compare setDeployerFees at +0xba and setFeeScale at +0x1a2.
Both successes store 0x0909. Thus the two fee spellings share one tag.
Which spelling was originally declared as an alias remains unknown.
The 15 unit variants and 8 nested Hip3Star alternatives explain 23.
The nested decoder call is at 0x444b11e. The field model follows the
MIT deploy.rs in src/node115-alt-trading-action-deserialize with the alias
added from these observations. No claim about action execution.

## Implementation and comparison

The probe uses RE-008-alt-exchange-book-rmp/harness/l by path, instantiates
typed Vec and L1Map consumers and retains the User set iterator methods.
The earlier trigger-rows probe emitted 1,258 bytes for the multisig visitor.
The retained iterator methods and seven codegen units reproduce the inline
cleanup loop with an out-of-line iterator step. This is a sufficient build
configuration. The original compilation partition is unknown.

Two clean builds agree on bodies.bin and census.json. Three qualified,
zero raw-equal bodies, zero mismatches among these three. 3,425/3,653 bytes
agree raw, 3,413/3,413 outside 60 four-byte PC32, PLT32 and GOTPCREL
fields with addend -4. The census retains both hashes, differences, symbols,
target destinations, GOT slots and exception bytes. Each displacement
mutation passes masking alone and fails destination checking. The replay
also rejects a one-byte shift, opcode flip, changed table pointer and
exchanged enum visitors. A third build giving SetFeeScale its own unit
variant differs only at +0x167 (24 versus 23). LSDA bytes match.
CIE/FDE comparison excludes the personality pointer, CIE reference, initial PC
and LSDA pointer and checks their roles separately. The target personality
slot 0x64efa28 resolves to 0x5cad7b0.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12, Capstone 5,
pyelftools and GNU c++filt. Run from repository root with fresh output
directories and Python assertions enabled. Cargo.lock and build.sh pin the
offline release probes with ThinLTO, overflow checks, v0 symbols and saved
objects. No captured or built executable is run.

```sh
p=research/work-items/RE-001-node115-foundation-rmp-user-sets
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/users13-$i"; done
bash "$p/control.sh" work/separate13
python3 -B "$p/replay.py" work/users13-1 work/users13-2 --control work/separate13 >work/sets13.log
cmp "$p/offline.log" work/sets13.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Capture used replay.py with --write. Registration uses the census.py
command with --register followed by make catalogue.

## Results and limitations

The census reports extra symbol-based helper checks without registration
or recursive binding claims. The User and MultiSigSigners readers, iterator,
map drop, Vec drops and custom error constructor qualify. The three builders
are 723/738, 675/706 and 486/487 bytes (compiled/target in table order).
The Outcome and HIP-3 enum readers are 541/585 and 404/432, the common set
reader 2818/3109 and the observed 32-byte growth instance 88/100.
Allocator and PLT bodies, final placement, indirect dependencies, data and
vtable closure and whole-ELF identity remain open. No gate change.
The separate ValidatorState probe is excluded at 1218/1102. Next check
whether retaining the User and EpochDelegation map iterator changes
the error path at 0x3766880.
