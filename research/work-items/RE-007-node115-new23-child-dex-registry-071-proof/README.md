# RE-007 #3920 · #115 clearinghouse key-vector consumers and collector bindings

Tested base 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db, Linux x86-64.
Static input artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this packet changes. It supplies the verifier, raw build and comparison
log, these findings and a relative checksum manifest.

## Replay at repository root

```sh
p=research/work-items/RE-007-node115-new23-child-dex-registry-071-proof
python3 "$p/verify.py" >work/071replay &&
cmp "$p/offline.log" work/071replay &&
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Requires the supplied work/index/node-115-fde.tsv, pyelftools and Capstone
5.0.7. The verifier checks actual .eh_frame PC-relative starts, CIE references
and lengths against the index. Cargo +1.95.0 builds the b/Cargo.toml child
with --release --locked --offline -j2, save-temps and v0 mangling in
work/071build. Clean rebuild and cached replay agreed. No target execution.
On the tested base make doctor passed. make verify stopped in verify_packets
with a packet file digest mismatch for ../../../src/exchange/src/perp_trade_limits.rs.
Clean rebuild on ad6844e07f14ab6dfd197ca8284240c0fc5a440e had the same packet
output and an unrelated make verify failure on src/evm-rpc/src/handlers.rs.
Before Boat updated the checkout, 989d665b6b instead failed on
src/node115-frame-stream/src/lib.rs. No such path is touched here.

## New observations

The RE-007-i3916-dex-registry-l1map-keys packet names caller starts and
masks the collector relocations. RE-001 loc-edge-2a89057 and loc-edge-55898d7
trace the location operand. RE-008 clearinghouse-list-115 already lists the
middle consumer edge. Here the intervening vector flow is checked across
three complete 1087-byte caller FDEs. Each references the same
l1/src/dex_registry/clearinghouses.rs line 11 column 29 record at 0x648b990.
That record anchors the containing code, without assigning that line to the loop.

| Caller | Collect site → collector | Per-key call → 1226-byte FDE |
|---|---|---|
| 0x2a88c90 | 0x2a88f84 → 0x22b2450 | 0x2a88fea → 0x2a84990 |
| 0x55890d0 | 0x55893c4 → 0x5ac9df0 | 0x558942a → 0x55817e0 |
| 0x5589510 | 0x5589804 → 0x5ac9df0 | 0x558986a → 0x5581cb0 |

Each entry reaches the checked sequence by direct CFG traversal, treating
calls as returning for normal flow. RSI points at rsp+0x38, RDI at rsp+0xf0.
The three result words feed the saved allocation count, R12 base and RBP
count respectively. Zero count skips the loop. Otherwise R15 advances from
zero by eight until count times eight. Each load into RDX reaches the consumer
with ECX zero and stack dwords 2 and 3. Both paths test the saved allocation
count separately and skip sdallocx for zero, otherwise passing base, allocation
count times eight and flags zero. The next step adds 0x670 to R14.
This supports iteration over an owned snapshot of u64 keys, with separate
length and capacity. Consumer effects, value type and business meaning of
the constants remain open. The CFG check excludes exception propagation and
does not claim full caller equivalence or an exhaustive caller census.

## Coordinator candidates

Existing dex-registry rows node115-dexreg-l1map-keys-22b2450 and
node115-dexreg-l1map-keys-5ac9df0 can be reviewed for stronger comparison.
The seed catalogue is empty. The byte catalogue records 728 and 730 raw
equal bytes out of 757 each. All 29 + 27 differences lie in 16 ELF fields
(64 bytes). Independent predictions leave zero differences over 1514 bytes.
No new coverage, registry edits or gate changes.

The child dex_registry_keys_bin selects tikv-jemallocator 0.6.0 and calls
dex_registry_keys::exercise_all. The built recon ELF has a direct keys
wrapper call to the Value176 collector. offline.log includes its complete
post-ThinLTO object hex and RELA records. This harness is a build device.
For each place P the verifier compares the signed little-endian value
destination + addend - P directly, without modifying code or reading the
collector operands to choose destinations. GOTPCREL uses the slot address.
RE-002 sort-reverse-link fixed_bindings supplies those slots and the unwind
stub. The log resolves the slots via RELATIVE entries and the verifier checks
the stub against the named .rela.plt import.

Disjoint 813-byte peers 0x22b2120 and 0x5aca0f0 each directly call one
iterator twice, then reserve and unwind. Their respective iterator/reserve
pairs are 0x238aaf0 / 0x231e050 and 0x51380a0 / 0x5963a10.
RE-002 wave20-mono-link and sort-reverse-link independently identify the
helper families. All four linked helper slices match their full target FDEs.
This establishes placement for the collector references only. The child's
own iterator is 519 bytes versus 551 in the node, so helper build equivalence
is explicitly open. Swapping peer pairs fails on 12 bytes per copy.
Changing the first RELA addend by one fails at +0x60. Changing the caller
stride immediate from eight to four in a private input copy fails all three
loop checks. No captured code is run.
