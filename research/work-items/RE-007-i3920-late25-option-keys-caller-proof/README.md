# RE-007 #3920 · dex-registry · selector 6 in mode 4

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `f5117dd4f7fa083c6ca9362004dd9943f68da354`. The component, prior
#3926 packet and window shard were unchanged at shared checkout revision
`2dcdda41af4ee4f4c55ef76c163a98081b025f36`.
All addresses are ELF virtual addresses. The captured node was never run.

## What the callers establish

#3926 identified three calls to two collectors. The unresolved question was
how their tagged rows reach the next call. In each caller the signed table
entry at RCX index 6 selects the map at receiver +0x6c8. The low byte of
incoming EDX independently controls consumption. The following edges are
verified from the ELF, including the first call inside each 705-byte helper.

| Caller | Table | Collector call | Mode 4 call | Helper → next |
|---|---|---|---|---|
| 0x2c37ee0 | 0x60a78c | 0x2c38992 | 0x2c38290 | 0x2a88380 → 0x2a83ef0 |
| 0x5589950 | 0x926bd0 | 0x558a3c7 | 0x5589cf8 | 0x55883a0 → 0x55806e0 |
| 0x558a600 | 0x926bec | 0x558b0a0 | 0x558a9ab | 0x5588670 → 0x5580d10 |

* NEG overflow on the first map word selects the tree path. A null root
  gives iterator tag 0 and zero remaining, a non-null root tag 1 and count
  from +0x6e0. The ring path uses tag 2. It handles zero length separately,
  normalizes the head at +0x6d8 and splits only when length exceeds capacity
  minus normalized head. Three multiplies by 184 form slice boundaries from
  +0x6d0. The nine stack words go to RSI by address and RDI points to the
  three-word vector result. Exact stack offsets appear in offline.log.
* After collection the unsigned checks mode >= 2, mode minus 3 < 2 and
  mode == 4 select this loop for nonempty vectors. Zero length skips it.
  The loop advances 16 bytes. Both first and subsequent collector stores
  write tag 1 then key. The nonzero tag skips a bounds check and a
  0x510-stride lookup at row +0x58. The skipped path uses the second word
  as an index even for tag 0. This rules out treating the shared consumer's
  entire input domain as ordinary Rust Option values.
* The call receives the receiver, a pointer to a fresh 16+4 byte copy of
  incoming RSI data, key in RDX, tag XOR 1 in RCX and original key in R8.
  Thus the flag is zero even for key zero. The first caller also sets R9.
  All three helpers overwrite R9 from R8 and shift the arguments to make
  room for a result pointer. The loop exit checks capacity before passing
  capacity times 16 to the indirect call through 0x64df4a0.

## Rust and limits

`src/node115-dex-registry-l1map-option-keys/b/src/main.rs` exposes
`selector6.rs`. The adapter uses the actual library keys function and
projects only the common mode-4 arguments through a callback. The receiver
and helper effects remain external. The 20 bytes are opaque. The producer
uses the existing Some(key) representation and Value176 stand-in. The
original enum and value types, other modes, helper semantics and complete
caller equivalence remain open. No new matched windows or gate credit.

The probe compiles the real l1map.rs and keys.rs modules into an rlib,
then instantiates the adapter with a function pointer. The complete 259-byte
Linux STT_FUNC has a GOTPCREL reference to keys::keys, a zero-length exit,
a 16-byte loop and a callback with the projected arguments. This isolated
build has a defensive expect failure for an impossible tag and a separate
keys call. The target inlines iterator setup. No byte match is claimed for
this adapter. The CLI exercise and library source are unchanged.

For the pre-existing two 789-byte windows the verifier independently reads
the FDEs and compares both SHA-256 pairs using the shard and #3926 bodies.bin.
It masks only four-byte call operands at offsets 96, 234, 251, 484, 630,
747, 777 and 785. Raw equality is 760/789 and 762/789. Both windows match
outside those fields, neither matches raw, zero unmatched. The collector
relocations remain unlinked. Changing XOR 1 to XOR 0 in memory after digest
validation fails the instruction check in all three copies.

## Offline replay

Python 3.12.14, pyelftools 0.33, Capstone 5.0.7 x86-64 Intel detail,
GNU objdump 2.47.20260726 for exploration, rustc 1.95.0 (59807616e).
The verifier emits a Linux object at opt-level 3 with overflow checks and
runs only native independent tests. Run from repository root with work/ present.

```sh
P=research/work-items/RE-007-i3920-late25-option-keys-caller-proof
S=src/node115-dex-registry-l1map-option-keys
python3 -B "$P/verify.py" >work/recheck
diff -u "$P/offline.log" work/recheck
CARGO_TARGET_DIR="$PWD/work/target" CARGO_NET_OFFLINE=true cargo +1.95.0 test --manifest-path "$S/Cargo.toml" --offline --locked --workspace -j1
rustfmt +1.95.0 --check --edition 2021 "$S/b/src/main.rs"
T=tests.test_dex_registry_l1map_option_keys_115.DexRegistryL1MapOptionKeys115Test
python3 -B -m unittest "$T.test_committed_bodies_compare_with_target" "$T.test_shard_windows_are_records"
```

Replay from a temporary repository layout in work/ gave an empty diff.
Locked native Cargo tests passed 4/4 with the vendored dependencies, formatting
passed and both static Python cases passed. The prior Linux ThinLTO rebuild
case requires native ELF output and was not run on macOS arm64.
