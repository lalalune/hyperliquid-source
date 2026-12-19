# RE-010 #3925 | Subaccount address derivation at 0x366aca0

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9a8b13e0d1. Can a single Rust build replace the lookup and ABI
stubs in the address calculation and recover the call and cleanup edges?

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, rustc 1.95.0 (59807616e) and Cargo 1.95.0. Static only. Use
two empty output directories. No executable under study is run.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-address-abi
(cd "$p" && sha256sum -c MANIFEST.sha256)
# Cold cache only
cargo +1.95.0 fetch --locked --manifest-path "$p/harness/Cargo.toml"
export CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps'
for n in 1 2; do
  cargo +1.95.0 build --locked --offline --release -j 5 \
    --target x86_64-unknown-linux-gnu --manifest-path "$p/harness/Cargo.toml" \
    --target-dir "work/address-abi-$n"
done
python3 "$p/check.py" work/address-abi-1 work/address-abi-2 >work/address-abi.log
cmp "$p/offline.log" work/address-abi.log
python3 -m pytest -q tests/test_vaults_i3925_{identity_batch1,subaccount_abi_encode}_115.py
```

The MIT harness combines the layout and error enum from
[the cleanup harness](../RE-001-i3925-vaults-subaccount-modify-cleanup/)
with [the ABI build](../RE-001-i3925-vaults-subaccount-abi-encode/).
The error enum reserves unknown tags and supplies a 112-byte result
layout. The 16-byte companion key follows the
[lookup probe](../RE-002-node115-indexmap-vector-reads-link/probe.rs).
Upstream dependencies keep their licenses. The vendored IndexMap 2.10.0
and hashbrown 0.15.4 serve the tracker. The lock also includes a different
IndexMap for build dependencies. This is a comparison harness. The original
crate graph and type names remain unknown.

## Evidence

ELF VAs, exclusive ends. Both builds agree on the linked ELF, object
bodies, symbols and relocations. Each object section length matches its
linked STT_FUNC and both .text FDE extents. Raw equality after placement
includes all displacement bytes.

| Body | Range | Object equal | Placed equal | Fields |
|---|---|---:|---:|---:|
| SubAccountTracker address | 0x366aca0..0x366af57 | 648 | 695 | 12 |
| ethers-core tuple encoder | 0x44e8140..0x44e82c5 | 345 | 389 | 11 |
| Token drop | 0x3d8fae0..0x3d8fc71 | 349 | 401 | 13 |
| Vec of Token drop | 0x44e3500..0x44e35c0 | 169 | 192 | 6 |

The creation FDE calls through 0x64e6a40 at 0x366a6e6. The address
routine's direct call at 0x366ade4 now resolves in the rebuilt ELF
to the actual ethers-core 2.0.14 tuple method. The lookup also resolves
to the compiled IndexMap method. The first two object bodies equal the
prior separate builds. A consistent source interpretation uses the
string createSubAccount, the master address, a u64 count (zero if
absent) and nonnegative milliseconds. It takes the first 20 bytes of
Keccak-256 of the ABI encoding. The observed code cannot distinguish
all source types or spellings that give this layout.

## Implementation and comparison

The release profile uses opt-level 3, overflow checks, ThinLTO and
two codegen units with 16 for the probe and ethabi. With two for ethabi
its encoder was 715 bytes against 587. Without the second key width
the map hash was 355 against 363. Both helpers now match outside their
own relocation fields. These are experimental settings.

check.py reads the saved compiler sections and RELA records. Only four
bytes per PC32, PLT32 or GOTPCREL field are masked for search. To place
the fields, it adds the compiler addend of -4 to the destination and
subtracts the address of the field. Prior observations informed the
following rules. The seed and encoder are both zeroed in the prediction
input. The encoder VA is a known placement from the earlier ABI packet.

* The creation call at 0x366a67b selects the lookup among four masked
  hits. Its hash agrees with creation at 0x366a781. The linked lookup
  also calls the matching 300-byte probe. The tag has one literal hit.
* Unique masked bodies select the Keccak pair, ethabi encoder, allocation
  error dispatcher and cleanup panic. Of two 19-byte allocation failures
  only one ends at the dispatcher. Relative slots select the GOT entries.
  The independent RE-002 jemalloc build identifies malloc and sdallocx.
  The dynamic memcpy symbol and the creation resume PLT edge bind the
  remaining external calls.
* Nineteen vector and nine token cleanup bodies match under masking.
  Both vector drop calls must reach the same matching token destructor.
  The nearest such vector to the encoder selects 0x44e3500 and its
  callee 0x3d8fae0. Locality is a hypothesis. The vector edges participate
  in selection, so this part is a consistency check. Each destructor has
  one full raw hit. The token switch uses nine compiler labels, each
  derived from a section relocation. Scanning aligned .rodata for all
  nine relative entries identifies 0x7bdfb4 without using the token LEA.
* CIE personality, FDE backlink, function PC and LSDA references are
  relocated. All four CIEs and LSDA records agree. Both cleanup FDEs
  agree. The linked seed and encoder FDEs each have four extra trailing
  DW_CFA_nop bytes and a different length word. Both forms are retained.
* Wrong bindings, alternate direct calls, shifted starts and truncation
  fail. A one-bit change at each byte passes the masked check only inside
  a field. Every such change fails the placed comparison.

## Results and limitations

offline.log records 1,677 fully placed bytes across four existing
intervals. Only the 695-byte seed is first-party vaults code here.
The other nine same-build helpers cover 3,346 bytes with 85 unplaced
fields. records.json gives the observed destinations and offsets into
object.bin and placed.bin. Use check.py --write to regenerate these
files. Helper internals, the system providers, allocator build differences,
transitive unwind behavior and whole ELF layout remain open. No registry
change or gate credit. The seed is inline in the root registry and the
other bodies belong to dependency shards. Next compare the caller at
0x366a620 with the real lookup and derivation path.
