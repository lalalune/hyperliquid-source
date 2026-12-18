# RE-005 #3912 · ValidatorL1VoteAction in MessagePack at 0x50cbfe0

Action-wire on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline b3cb0dcbab. One .text FDE [0x50cbfe0, 0x50cc487) in
ELF virtual addresses. All analysis is static. No captured program or
linked probe was executed.

## Evidence

Three direct calls at 0x528ac14, 0x5302ece and 0x530c029 come from
FDEs beginning at 0x528a930, 0x5302e20 and 0x530bf30. The writer takes
the result pointer in rdi, vote in rsi and serializer in rdx. At
0x50cbffb it loads the initial word. Words up to 0x800000000000000c
select arm 5, higher words subtract 0x800000000000000d modulo 2^64.
This assumes valid enum data. At 0x50cc019 the code takes the address
of the seven signed displacements at 0x91a264. The compiler table
reproduces the following offsets from the function start.

| Index | Tag | Offset | Dispatch |
| ---: | --- | ---: | --- |
| 0 | D | 0x49 | newtype at 0x53001a0 |
| 1 | Q | 0x1bd | pair, address then bool |
| 2 | C | 0xa1 | pair, string then address |
| 3 | P | 0x147 | pair, string then bool |
| 4 | G | 0x7a | joins P at 0x50cc149 |
| 5 | O | 0x280 | newtype at 0x52ff1a0 |
| 6 | E | 0x2b4 | five fields via 0x52fe250 |

The type literal ValidatorL1VoteAction at 0x91c1d4 is passed with
length 21. Tags DQCPGOE occupy 0x91b6aa through 0x91b6b0. Three pair
openings call 0x52f07e0. In Q the address starts at +9, with 20 input
bytes and a 42-byte output buffer. Calls at 0x50cc104 and 0x50cc203 go
through the RELATIVE slot at 0x64e4d08 to 0x2eabb50. The address text
is passed to 0x57cf860. The byte at +8 in Q and +32 in P or G joins
the boolean path at 0x50cc223. The code ORs with 0xc2, calls 0x57d0b20
and appends the marker. The full buffer path at 0x50cc3f5 grows to at
least eight bytes through 0x5963650. A failure at 0x50cc42b stores
0x8000000000000000, zero and 0x2600000003 in the result.
At 0x50cc45f a second reserve path sets edx, ecx and r8d to one.

E emits token through 0x57cf860 and 0x57d00b0. technicalStaker and
treasuryStaker call 0x526efb0. treasuryEvmAddress and evmRebalanceContract
call 0x526f1d0. Both 161-byte helper objects agree outside their fields.
Their first key distinguishes the two specializations in the record.

## Implementation and comparison

[build.sh](build.sh) uses the existing locked RE-010 rmp0814 named
binary, src/node115-alt-trading-action-serialize, rmp 0.8.14 and
rmp-serde 1.3.0. A private copy of the latter keeps the three enum
opening methods out of line. An additional Vec of u64 reserve root
preserves the element size and alignment parameters. This infers a
borrowed Vec specialization. The original graph and flags remain
unknown. The other two ValidatorL1VoteAction symbols in the positive
build are 1,074 and 2,169 bytes. The selected writer is the only one
calling finish_grow.

Two clean builds agree on the 1,191-byte STT_FUNC, its relocation
offsets, symbols by role, CIE and CFI. No LSDA. One writer qualifies,
zero are raw-equal. [bodies.bin](bodies.bin) holds the unplaced bytes.
1,049 bytes match raw and 1,027 of 1,027 match outside 20 PC32,
19 PLT32 and two GOTPCREL fields. Each is four bytes with addend -4.
[census.py](census.py) blanks the target with 00 and ff separately,
checks the switch, literals, hex slot and inbound calls, then places
the assigned destinations relative to each field end. The placed
result has no raw credit. Each omitted field and each individual
destination increment changes the result. The comparator rejects
endpoint corruptions and lengths off by one.

[offline.log](offline.log) records the control without the u64 reserve
root. The compiler removes two argument loads, leaving 1,180 bytes.
This is a full extent mismatch. No partial alignment credit.

## Limits

Four of twelve same-build helper rows qualify outside their fields.
The variant openings, write_str, write_uint, hex and reserve differ.
Their destinations are assigned by call context and helper roles.
The [vendor census](../RE-002-node115-vendor-census/) associates
0x2eabb50 with impl-serde to_hex_raw. The local independent formatter
is 558 versus 398 bytes. The [rmp link packet](../RE-002-node115-rmp-encode-link/)
associates 0x57d00b0 with rmp 0.8.15. Our write_uint at writer offset
810 is 1,763 bytes in build a and 750 in b versus 405 in #115.
[census.json](census.json) preserves both helper bodies and fields.
Repeating both builds with the same source directories and new target
directories reproduced that split. The cause is unresolved. Reproduction
checks require the indicated directory names and order.

No helper or twin credit. Nested calls, helper unwind, data and
whole-program identity remain open. No vtable operand was identified
in this writer. No gate change. Next test the uint codegen with the
RE-010 alt-action harness and its locked rmp 0.8.15.

## Reproduce

From the repository root on Linux x86-64 with rustc and Cargo 1.95.0,
GNU binutils 2.42, Python 3.12 and locked offline dependencies.
Use fresh directories. ThinLTO with 13 dependency units and nine
units in the binary crate.

```sh
d=research/work-items/RE-005-rmp-validator-vote-50cbfe0
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d --no-show-raw-insn --start-address=0x50cbfe0 --stop-address=0x50cc487 artifacts/node/115/hl-node
bash "$d/build.sh" work/rv24a
bash "$d/build.sh" work/rv24b
bash "$d/build.sh" work/rv24control control
python3 -B "$d/census.py" --builds work/rv24a work/rv24b work/rv24control
python3 -B "$d/census.py"
for i in a b; do
  export CARGO_TARGET_DIR="$PWD/work/rv24repeat$i" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=5
  cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "work/rv24$i/harness/Cargo.toml" --bin named -- -Ccodegen-units=9
done
python3 -B "$d/census.py" --builds work/rv24repeata work/rv24repeatb work/rv24control
python3 -B tools/byte_window_overlaps.py
```

For registration append `--write --register` to the first census
command and run `make catalogue`. The registrar applies the delta to
fp-action-wire.json through register_census_delta and byte_windows_io.
