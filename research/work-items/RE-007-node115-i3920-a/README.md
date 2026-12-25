# RE-007 #3920 · Existing HIP-3 RegisterAsset auction admission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence revision 45bdeafe4ff102700e1fd6186ba8396f6b380345.
Component dex-registry. How does a time-priced registration select a charge
before stake, including a present zero maxGas?

## Evidence

The supplied lalalune #3920 remains relevant. The progress table already
has 649 windows and RE-007-i3920-dex-creation-limits covers earlier work.
Block actions still lack the deploy handlers. In registry.rs fixed_charge
returns Ok(None) for both exemption and a pending dynamic quote.
RE-007-i3920-register-asset-charge covers the fixed route,
RE-010-node115-deploy-admission uses helper doubles and gossip_bid.rs
quotes for another caller. This packet adds the missing Rust composition
for existing rows, using real dex-registry admission and balance checks
and node115-price-core with the registry clock and cap rules. No shared edits.

### Observations

static.log records ELF VA ranges from the FDE index with truncated body
hashes, direct and RELATIVE-bound calls, exact branch and constant bytes.
The seed catalogue has no inferred seeds. No normalization or byte match.
At 0x2c462b2..0x2c46320 R9 zero and R8 bit zero set select reserve.
The handler passes both words and that flag via the stack to 0x2c4e2c0.
With reserve set, 0x2c4e347 takes a fixed price for a nonzero context
byte. Otherwise 0x2c4e36f and the ordinary call 0x2c4e413 resolve to
0x3be5790. Both take the exchange clock at +0x60. Only the ordinary
path tests the optional bound at 0x2c4e444 and branches above it at
0x2c4e45c (0x18e). This precedes the common 0x3bf4fa0 affordability
check (failure 0x18f). Both local errors store token at +16 and leave
price unwritten. Early time (0x18d) precedes opening below floor (0xc4).

### Inference and comparison

Use canonical Option words as maxGas following RE-007-i3920-register-asset-adapter.
Some(0) requests reserve and can admit a positive dynamic price. A 550
quote passes 550 and fails 549 before any payer lookup. tests.rs checks
11 static branch predictions including quota, corrupted inputs, hold carry,
delegated payer and lazy reads. InvalidClock is a model refusal only.

The separate shared-helper comparison takes archived #115 interpreter
outputs from RE-010-node115-gossip-priority-handler/cases.tsv, pinned
by replay.sh. Select the default IP, open slots, nonnegative seconds
and statuses 0, 398, 399, 397 or 196. Use paid price on success and
reported quote on cap or funds failure, or the time/floor rejection.
Reproject each with full funds and no cap or reserve. 691 prices, 4 early
times and 123 inverted ranges agree in both modes. These are shared quote
observations, not 1,636 captured RegisterAsset runs. Four Rust mutations
fail as recorded in controls.log. Only independent Rust executes here.

### Replay and limits

From repository root run

```sh
make doctor
make verify
bash research/work-items/RE-007-node115-i3920-a/replay.sh
```

Doctor ran. Verify stopped at the preexisting tools/elf_index.py packet
digest mismatch. Replay includes exact offline build and comparison commands.
Rust 1.95.0 (59807616e), Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32, GNU readelf 2.42. Two Cargo jobs maximum.

Requires an already resolved Existing row and valid ordinary non-leap
Unix timestamps. No packed calendar decoding, panic equivalence, invalid
option representation, PrepareNew, stake, transfer, mutation or reload
claim. Next connect the admitted tuple to the existing stake and commit
path and test isolation through reload. No identity rows or gate changes.
