# RE-007 #3920 · Clearinghouse selection after parsing a coin

Linux x86-64 node #115, ELF VAs in artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `9f641c3d1595b6eea2d0a3686ae5d7fc7c47c512`. Component dex-registry.
The assigned child `src/dex-registry/identity/clearinghouses_names/ext/Cargo.toml`
defines a dependency-free carrier probe. Its sibling l1 uses these layouts and
app is a link root. None is a production caller.

[Prior identity](../RE-007-node115-dex-registry-clearinghouses-identity/README.md)
compared the symbol wrapper and excluded callers. The
[location record](../RE-001-node115-loc-edge-2b7cd73/README.md) identified
the bounds failure here. This packet answers which row reaches the downstream
call and which bytes escape each earlier failure in the enclosing 893-byte FDE.
Candidate for coordinator review is the caller binding at 0x2b7cad3, without
a new byte window, membership or gate.

## Observations

* The 170-instruction decode begins at 0x2b7ca30. The caller constructs the
  colon search state from argument three (+8 pointer, +16 length), calls
  0x43cd290 and selects either (1,0) or (original pointer, match start).
  This mirrors the wrapper's prefix selection inline. There is no call to
  0x446aef0 on this path. RSI at 0x2b7cad3 is original RSI + 0x1330.
* Slot 0x64e6a68 binds that call to 0x446af70. Tag 0x1a2 at stack +0x90
  passes its payload (+0x98) in RCX to 0x421a8b0 via 0x64e69b8.
  RSI/RDX now contain the **full original** pointer/length.
* On either unequal tag the output at original RDI receives exactly the
  corresponding 112 source bytes. The first path stages bytes through the
  lower stack area. AX carries the tag, R15 carries bytes 8..15, and the
  common tag store is 0x2b7ccfd. The verifier tracks byte origins through
  scalar and vector moves on each edge independently, including padding.
  This describes physical transfers only.
* The second success takes the u64 at stack +0x28. For value x, the unsigned
  high multiply and shift give floor(x M / 2^75), M = 0x346dc5d63886594b.
  Since 10000 M = 2^75 + 432 and 432 (2^64 - 1) < 2^75, rounding adds
  strictly less than 1/10000 to x/10000. No integer boundary can be crossed.
* The quotient q must be below [context+0x1340]. Otherwise the code stages
  0x156 and reaches an unwrap failure string and call followed by UD2.
  In bounds, RBP becomes [context+0x1338] + 1296 q. Under SysV callee-save
  rules the intervening branches retain this pointer and x for RSI/RDX at
  0x2b7ccf3 (slot 0x64e77b8 to 0x2ed5b30). The original lookup pointer
  is not the source of this final RSI.

## Inference and limits

Following the [parser witness](../RE-010-i3924-action-dispatch-perp-coin-parsers-wave4/README.md),
interpret the first payload as a borrowed clearinghouse, the second as
a perp identifier, and q as its DEX index. The two rows could coincide.
No equality invariant, parser internals, address substitution semantics,
unwind behavior or downstream result meaning is established. Next trace
0x2ed5b30's use of the row. The Rust fragment captures only selection,
with parsing supplied as a callback. It exercises an empty named miss
and compares eight index cases and carrier sizes. Private padding prevents
safe direct construction of populated rows here. No compiler identity claim.

## Evidence

Run from the repo root with work/ available. Python, Capstone (Intel x86-64,
detail enabled), pyelftools and rustc versions are in [offline.log](offline.log).
The verifier checks six actual PC-relative FDE records and their CIE encodings,
branch boundaries and selected paths. It reads ELF relocations directly.
No masks, captured execution or external inputs. Only probe.rs and its
independently reconstructed local libraries are compiled with rustc.

```sh
p=research/work-items/RE-007-node115-nested-dex-registry-009-proof
python3 "$p/verify.py" > work/nested009-replay.log
cmp "$p/offline.log" work/nested009-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Four single-bit changes to in-memory caller bytes after digest verification
are rejected by relocation, stride and two byte-origin checks. During development
the last shifted store was initially expected to duplicate a byte. It actually
leaves a gap and writes past the expected range, so the exact origin-map check
rejects it. No failing target observations were discarded.
