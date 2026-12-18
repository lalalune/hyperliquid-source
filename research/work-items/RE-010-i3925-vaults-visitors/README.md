# RE-010 #3925 | VaultRelationship MessagePack visitor placement

Linux x86-64 node #115, ELF VA coordinates, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout d6f503e279. The independent Rust implementation, lockfile,
original object bytes and relocation census come from
`RE-008-alt-oracle-hip3-template`, particularly harness/l/src/trackers.rs
lines 238–247. This upgrades six existing vaults windows in fp-vaults.
It preserves their census and prior candidates. No new physical coverage or gate.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. Only the build toolchain and static
comparison run. Neither compiled harness nor captured executable runs.

```sh
set -e
base=research/work-items/RE-008-alt-oracle-hip3-template
d=research/work-items/RE-010-i3925-vaults-visitors
(cd "$base" && sha256sum -c MANIFEST.sha256)
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work/v11
for i in 1 2; do
  export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
  export CARGO_TARGET_DIR=$PWD/work/v11/b$i
  (cd "$base/harness" && cargo +1.95.0 build -j 4 --release --offline --locked)
done
python3 "$d/check.py" work/v11/b1 work/v11/b2
```

Use two fresh target directories at one checkout path. The linked binary hash
in offline.log is local to this build. The replay checks the two local images
for equality, then checks records.json and placed.bin. Registry replay adds
`--register` to the Python invocation and runs `make catalogue`. Initial
generation used `--write`. The release profile uses ThinLTO, opt-level 3
and overflow checks. records.json includes original and placed hashes, all
symbol names, offsets, addends, destinations, helper candidate sets and frames.

## Observations

| Body | Complete .text FDE ranges, end exclusive | Slots per copy |
| --- | --- | ---: |
| visit_map | 0x2862730..0x2863212, 0x4444750..0x4445232, 0x4d623a0..0x4d62e82 | 71 |
| visit_seq | 0x2863fa0..0x28641cc, 0x44453d0..0x44455fc, 0x4d63120..0x4d6334c | 12 |

Two post-ThinLTO STT_FUNC bodies reproduce the original census bytes and RELA
records. Each matches exactly three equal-length target FDEs when skipping
only the four bytes at each PC32, PLT32 or GOTPCREL relocation. Across the
six disjoint ranges, 9,058 of 10,026 bytes agree before placement, including
incidental zero bytes. Computing S + A - P at 249 slots gives 10,026 of
10,026 with zero masks and exactly one raw occurrence per equal-length FDE
search. No helper, literal, frame, or variant array bytes enter these counts.

The map FDEs carry LSDA pointers to 0x23ec54, 0x339bb8 and 0x375c4c.
The initial 100-byte bound to the next table included three alignment bytes.
The type offset 0x5d after the first three bytes gives +96. The 87-byte
call-site table ends at +92. Action 7f 00 encodes filter -1, next 0,
with a terminating zero at +96. An initial four-zero type entry assumption
failed at +92. All 97 bytes agree per map copy. Sequence FDEs lack LSDA.
All six FDEs agree after recomputing CIE distance, start and (where present)
LSDA displacement. CIEs agree except the map CIE personality reference
at +19..+23. Its indirect personality implementation remains unverified.

## Placement evidence and inferences

The script predicts twice, once with every tested displacement erased.
It compares local helper object bytes outside their own relocation fields
against all equal-sized .text FDEs. The six 1910, 1553, 1943, 512, 4972
and 3185 byte helper families each have three hits. Pairing by ascending VA
is a layout inference. Calls and LEAs in the 4972-byte Parent reader select
formatting, custom error, tree drop, unwind PLT and cleanup GOT destinations.
The GOT points by RELATIVE to the only masked 20-byte panic helper.
The 3185-byte content reader calls the 93-byte invalid length helper.
Each selected 2074-byte content reader uniquely precedes that helper by
less than 4096 bytes. Nearest masked Content drop selects the 445-byte
copies, corroborated in two regions by separate readers at 0x2863220
and 0x4443c50. The former also supplies type and data references.

The three VaultRelationship / normal / child / parent pools and NormalChild
pairs occur in region order. Arrays at 0x643e020, 0x648a498, 0x649ba58
carry lengths 6, 5, 6 and three R_X86_64_RELATIVE pointers into those pools.
Of 175 masked 1769-byte helpers only one per array calls a 307-byte matcher
referencing it (0x28674a0, 0x44479e0, 0x4d63450). Each selected enum reader
calls that region's helper twice. At 0x2f37650 the reader spans 723 bytes,
where the build produced 738. The other two readers match under masks.
That middle helper has only call-edge evidence here.

Five candidate 32-byte vtables have zero drop and size, alignment one and
a RELATIVE reference to a matching 25-byte method naming the 40-byte
adjacently tagged enum expectation. Nearest to the variant array selects
0x643bb58, 0x6488c60, 0x649ad18. Region order and proximity are hypotheses
checked against the held-out fields. Selection rules were developed after
inspection of the target. No claim of a general linker layout follows.

## Controls and limits

Each shifted start, shortened range, first-byte flip, next-region substitution
and independently perturbed destination fails raw comparison. See offline.log.
Only these six visitors receive placement. Helper relocations, other tables,
incoming call completeness, the full ownership denominator and ELF identity
remain open. The next question is which build reproduces the middle 723-byte
enum reader and its 209-byte callee. The vaults identity gate stays false.
