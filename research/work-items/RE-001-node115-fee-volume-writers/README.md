# RE-001 #3929 — Fee volume writers in MessagePack

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 3c416e953e. Two empty-attribution residual-ledger-s3 rows.
Both are first-party fees serializers. No gate request.

## Observations

All addresses are ELF VAs in hex, ends exclusive. Both .text FDEs read
two words at +0 and +8. The count is the sum of the two nonzero tests.
The serializer byte at +1b selects map length 57cdfd0 or array length
57cee80. Zero skips the entire field. In named mode each remaining
field begins with a1 followed by its one-byte literal. The words go to
57cfd20. The caller checks the first result word against 2^63 + 4.
The failure path stores 2^63 followed by two words from the helper.

| Extent | Probe | Keys | Direct call sites |
| --- | --- | --- | --- |
| 4d764f0..4d766cd | PairAC | a c | 5316d68 |
| 4d77290..4d7746d | PairSR | s r | 53145d8, 4d70fc2, 4d78a86 |

The caller chain in census.json starts at 5aefeb0. The field
daily_exchange_scaled_and_raw_vlms at 93e83f goes through 5af00f1
to 52c1530, then 52c178e to tuple writer 53144a0 and 53145d8 to
PairSR. The user_states key at 93e7c1 leads through 5aeff8f to
528bf30 and 528c357 to 4d786d0. That body writes D, calls 52bf730
at 4d78a2c, writes S and calls PairSR at 4d78a86. A second body at
4d70b50 has D and S with the same destinations. In the D path,
52bf8ab and 52bf945 both call tuple writer 5316c30, which calls
PairAC at 5316d68. All sites are decoded from FDE starts.

## Inference and comparison

This supports AddCrossScaledVlm for PairAC and ScaledAndRawVlm for
PairSR. See RE-004-fees-volume-pairs for independent type strings
and RE-002-node115-trading-state-encoders/components.json for ownership
of these two records. The envelopes belong to other components.
The evidence supports two unsigned fields with zero omission. Units,
source type names and business arithmetic remain inferred or unknown.

The Rust probe uses derived Serialize with single-word
newtypes, default checks and an owned Vec writer. It retains the map,
array, unsigned integer and Vec reserve functions by address. The build
uses release ThinLTO, checked overflow, opt-level 3, 16 dependency units
and four probe units with LLVM import limit 100. One unit gave four
stable differences in named-flag tests. Three, five and six units gave
459 bytes with extra reloads and different reserve calls. The inputs
are unmodified vendored serde 1.0.229, rmp-serde 1.3.0 and rmp 0.8.15.

Both clean builds produce two distinct 477-byte bodies. Each has
453 raw equal bytes and 445/445 stable bytes. The exclusions are eight
compiler PLT32 operands of four bytes with addend -4 per body. All
destinations resolve to the specified helper entries. Each stable byte
mutation fails. Each operand mutation changes its checked destination.
Swapping the writers fails. Both CIE and CFA programs match with no
LSDA and shortened ranges fail. bodies.bin contains unlinked code.
census.json retains target hex, raw differences, helper results, frame
data and caller evidence. Rust tests cover layouts and 121 pairs per
writer across zero and the u8, u16, u32 and u64 marker boundaries,
both encodings and seven initial buffer capacities.

Both windows are relocation-qualified. The reserve function 5963a10
also qualifies locally. Map and array length helpers each measure 488
vs 291 and write_uint measures 926 vs 901. No credit for these helpers,
parents, deeper calls, final link placement, vtables, whole-ELF data
or unwind. Next compare the enclosing S and D paths in 4d70b50 and
4d786d0 with their exception tables.

## Reproduce

From repository root on x86_64-unknown-linux-gnu, rustc 1.95.0
59807616e, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7, GNU c++filt
2.42. Use a fresh output directory. Only the independent tests run.

    D=research/work-items/RE-001-node115-fee-volume-writers
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 "$D/census.py" work/fee-volume-repro --build
    python3 "$D/register.py"
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Initial generation adds --write to the census command and --register
to register.py before make catalogue.
