# RE-010 · SpotSend key selection at 0x245b8c0

Issue #3924, action-dispatch. Linux x86-64 node #115, linked ELF VAs.
Base ac7137e7e36c2a28c2816aa10296253ba150bc97.
Static input `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

The switch at 0x2bdb5b0 loads 0x60a080 at 0x2bdb5c8. Entry 29 reaches
0x2bdb76f, advances the input by eight and calls 0x245b8c0 at 0x2bdb776.
The complete FDE ends at 0x245b9b6. In order, the selector

1. Rejects a byte count at payload +40 of 101 or more with tag 0x158
   and the address of the header at payload +24.
2. Rejects a nonzero byte at context +0x42ac with tag 0x108.
3. Passes the pointer at payload +32, count and context +0x90 to the
   resolver. A miss returns tag 0x107 with a copied string, including
   the empty case with pointer 1 and zero length and capacity.
4. On success passes two absent endpoints and key (4, index) to the
   collector with output +8 and stores success tag 0x1a2.

## Evidence

All five four-byte displacements have addend -4. The verifier checks
the Rust ELF relocations, opcodes, symbols and resolved destinations.
In #115 it checks the call forms, direct target or dynamic relocation
and the same destinations from the independent
[central SpotSend admission](../RE-010-node115-spot-send-admission/README.md).

| Offset | Kind | Node destination | Central call |
| ---: | --- | --- | --- |
| 80 | GOTPCREL | 0x64e50f8 → token lookup 0x46dbba0 | 0x2c09c78 |
| 128 | PLT32 | BTreeSet collector 0x451e890 | 0x2c09cbf |
| 158 | GOTPCREL | 0x64df480 → _rjem_malloc 0x6355830 | 0x2c09d8a |
| 181 | GOTPCREL | 0x64df508 → GLOB_DAT memcpy | 0x2c09da5 |
| 242 | GOTPCREL | 0x64df498 → RawVec handle_error 0x141e264 | 0x2c09fc9 |

Two independent builds agree. One new complete function, zero raw-identical,
one relocation-qualified, zero unmatched. 230/246 raw bytes and 226/226
outside fields match. [records.json](records.json) preserves target bytes,
raw differences and hashes. [rebuilt.hex](rebuilt.hex) is the linked Rust
function without placement. Both sides reject all five call redirections.
Tests also mutate relocation definitions, guards and tags.

## Inferences and limits

The key types and collector follow the repository's MIT action-dispatch
checks and transfers modules. The lookup and error layouts adapt the
[admission probe](../RE-010-node115-spot-send-admission/main.rs).
The initial single-module rebuild had the right length but different
pointer registers and store order. Separate modules for the borrowed-name
lookup and collector produced the observed scheduling under thin LTO.

The token resolver models valid ordinary and outcome metadata with maps
using the [identifier observations](../RE-010-i3929-spot-send/README.md)
and the canonical decimal round trip and side check at 0x46dbf3f..0x46dbfc0.
Original metadata storage, exceptional paths and other error variants remain
unproven. The compiled resolver, collector and allocator have different
extents from their target counterparts. No helper, data, unwind, transfer
execution or gate credit. Next investigate the other key selector 0x23992e0.

## Reproduce

From the repository root with Python 3.12.3, pyelftools 0.33, GNU objdump
2.42 for inspection, rustc 1.95.0 (59807616e 2026-04-14), edition 2021,
opt-level 3, checked overflow, 16 CGUs, thin LTO, --emit-relocs and
vendored tikv-jemallocator 0.6.0 (two existing cfg warnings).
Only reconstructed Rust tests run. [Offline log](offline.log).

~~~sh
p=research/work-items/RE-010-node115-dispatch-low-spot-keys
python3 -B "$p/verify.py" --rebuild
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR="$PWD/work/spot-build" cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B -m unittest -v tests.test_dispatch_low_spot_keys_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
