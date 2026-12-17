# RE-009 #3923 · Four upper ABCI state maps and three value writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `432db8c937`. This packet tests whether the separate value calls
in three state writers serialize sequences of pairs, and which row goes with each.
All addresses below are ELF VAs. Bounds come from the captured .eh_frame and
linked Rust STT_FUNC extents. Only these seven complete FDEs are compared.

## Observations

| Parent | Key selected by parent | Call site | Map FDE | Ring stride | collect_seq |
|---|---|---|---|---:|---|
| 0x56751e0 | validator_to_profile | 0x56753db | 0x4da9f80 | 112 | 0x52be510 |
| 0x56795d0 | code_to_referrer | 0x5679a5f | 0x4daa060 | 48 | 0x52d1910 |
| 0x5aefeb0 | token_to_genesises | 0x5af0133 | 0x4da94e0 | 96 | 0x52b0aa0 |
| 0x5aefeb0 | token_to_max_supply | 0x5af0174 | 0x4da9cc0 | 16 | 0x52ece40 |

The parent writes the key conditionally through 0x57cf860. Each map writer
takes a map and serializer and constructs the iterator. The 112-byte case
multiplies by 0x70 at 0x4da9ff3. The two 233-byte cases triple the index and
shift by four or five at offsets 124, 135 and 146 (immediate bytes). The
supply case shifts directly by four. Its FDE ends at 0x4da9d9a, giving 218 B
instead of the issue's 219 B.

The profile sequence calls 0x531fe80 (20-byte address to 42 characters)
and 0x51a94e0. The latter writes six fields in order. The first is node_ip,
with variant Ip and an IPv4 writer at 0x50a26e0. Both images have four
unsigned octet writes, the decimal digit table and a string alternative.
Name and description use the string path. The byte at +0x50 goes to
0x52eff10 (boolean marker 0xc2 OR value), the word at +0x30 to unsigned
encoding, and the final field goes through 0x520cd30 (signer, Address).
The referral sequence writes a string followed by the same address form.

The genesis sequence reaches 0x4d77b00 and 0x4d77e00. Both write user_balances,
existing_token_balances and blacklist_users. The direct path uses 0x52d3e50
(address and unsigned value), **the same 0x52ece40 as token_to_max_supply**
(two unsigned words), then 0x52ca1d0 (address set). The buffered paths use
0x52cedd0, 0x52a7860 and 0x52808c0 respectively. The two pair paths reach
different tuple helpers. Both set paths call the same tree iterator at 0x5138730.

## Implementation and comparison

[Independent Rust](probe/src/main.rs) uses the in-tree wave 12 base_l1map
iterator over a tree or a deque. The Fields struct instantiates the four
calls in one build. The separate to_vec_named references keep their return
ABI visible. With only Fields, the 112-byte row probe shrank to 208 B.
Balances inlines the inner iteration in both genesis specializations.
The outer Fields layout, type names, domain units and exact Rust types are
inferences. The address formatter models lower-case prefixed hexadecimal.

| FDE | Length | Raw equal | Equal outside RELA |
|---|---:|---:|---:|
| 0x4da9f80 | 219 | 215 | 215/215 |
| 0x4daa060 | 233 | 229 | 229/229 |
| 0x4da94e0 | 233 | 229 | 229/229 |
| 0x4da9cc0 | 218 | 214 | 214/214 |
| 0x51a94e0 | 630 | 559 | 546/546 |
| 0x4d77b00 | 760 | 721 | 716/716 |
| 0x4d77e00 | 1083 | 1046 | 1039/1039 |
| Total | 3376 | 3213 | 3188/3188 |

All seven are relocation-qualified, zero raw-equal and zero unmatched.
[records.json](records.json) gives each four-byte operand, addend, symbol,
both endpoints and helper hashes. [verify.py](verify.py) pairs decoded
instructions with .rela.text in order, checks S+A+4 and resolves E8 PLT32
calls and PC32 RIP data on both sides. The buffered movups at 0x4d77fa3
loads 16 bytes of existing_token_balances. The full 23-byte key is checked.
The remaining key bytes are immediate. The comparison rejects every
single-byte XOR-1 mutation and one same-kind redirect per operand on each side.
Only unchanged compiler output enters bodies.bin.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33, Rust 1.95.0 and a C build toolchain for jemalloc, run

```sh
p=research/work-items/RE-009-node115-abci-high-state-maps
python3 -Bu "$p/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/map-tests" cargo +1.95.0 test --offline --locked --manifest-path "$p/probe/Cargo.toml"
python3 -m unittest -v tests.test_abci_high_state_maps_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) covers clean offline builds and tests. The probe
uses edition 2021, opt-level 3, ThinLTO, checked overflow, 16 codegen units,
tikv-jemallocator 0.6.0 and --emit-relocs. No captured program is executed.

Helper roles are checked by references, markers and call trees. Their code
sizes and inlining differ. In particular the probe folds the Address newtype
on the signer path. No helper identity, unwind identity, complete snapshot
round trip or gate change is claimed. Next, recover the buffered profile
writer at 0x51a9130 and its signer path.
