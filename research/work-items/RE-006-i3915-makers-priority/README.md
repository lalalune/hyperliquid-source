# RE-006 #3915 perpetual priority calculation for fills and resting orders

- Component `orderbook`, node #115, Linux x86-64
- Target `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source base `7f21f18d2f99514a8d8d5c84635931ecb883bada`
- Claim is limited to two complete rebuilt functions and their relocation and fixture checks. No completion gate requested.

Two independently compiled Rust functions each span 957 bytes. Their unplaced code has **1,690 / 1,690 matching bytes outside real relocations**. Both complete bodies compare equal after placement at the verified call and data destinations. The registry shard `research/byte-windows/ob-makers.json` uses the original compiler sections and real relocations. It grants no separate credit for the exception tables, replayed callees or already registered helpers.

## Reproduce

Run on Linux x86-64 with the authenticated #115 artifact, rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3 and Capstone 5.0.7. From the repository root, retaining the companion `RE-006-i3915-makers` packet with its shared ELF and interpreter helpers, run

```sh
P=research/work-items/RE-006-i3915-makers-priority
D=work/re006-i3915-maker-priority
RUSTUP_TOOLCHAIN=1.95.0 python3 -B "$P/check.py" --out "$D"
cmp "$P/bodies.bin" "$D/bodies.bin"
cmp "$P/records.json" "$D/records.json"
cmp "$P/comparison.txt" "$D/comparison.txt"
cmp "$P/transcript.txt" "$D/node.txt"
cmp "$D/node.txt" "$D/rust.txt"
cmp research/byte-windows/ob-makers.json "$D/ob-makers.json"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

`check.py` compiles in two fresh output directories, checks every section and relocation, then compiles a deliberately incorrect niche variant and a separate Rust fixture executable. It loads the generated shard with the stock coverage reader in a temporary isolated directory. The source uses Rust sysroot crates only. Direct rustc invocations and hashes appear in `offline.log`. Scratch outputs include the exact test inputs and both output transcripts. One copy of the equal outputs is retained in `transcript.txt`. The target is read and interpreted offline. Only the synthetic Rust tests run as a native executable.

## Target evidence

The original static lead was the pair of calls reached through the constructors of `RE-006-i3915-makers`. The two resting-order callers previously reconstructed in `RE-006-node115-orderbook-perp-order-quote` reach the same helpers. The earlier maker packet preserves the 956-byte priority candidates, which had the wrong stack lifetime, token metadata pointer, division guard and floating-point conversion. This packet resolves those differences without changing the earlier result. The Rust `Decimals::scale` follows the MIT checked-power helper in `RE-004-node115-stream-e1-byte-matches/lib.rs`. The prior RE-010 resting-priority and exchange source were semantic leads for the fixtures.

| Target VA, end exclusive | FDE / LSDA | Constructor / resting calls | Rust | Raw equal | After placement |
| --- | --- | --- | --- | ---: | ---: |
| `0x57ccb40..0x57ccefd` | `0x1376db0 / 0x3ce004` | `0x50bddaf / 0x556c9f8` | `small` | 860 / 957 | 957 / 957 |
| `0x57ccf00..0x57cd2bd` | `0x1376e04 / 0x3ce028` | `0x50be1cf / 0x556c538` | `large` | 863 / 957 | 957 / 957 |

Each target is one exact `.eh_frame` interval. Each candidate spans its own `.text` section and one 957-byte STT_FUNC. Both decode into 214 instructions with identical instruction boundaries and internal branch destinations. The complete corresponding 36-byte GCC exception tables are also byte-identical. The validated call-site records include the invalid-dex error cleanup, unwind resume and secondary panic route. The `0x45547e0` binary search (289 bytes) and `0x3c4b280` decimal scale (140 bytes) independently match as well. At `origin/main` snapshot `ef5ffa40241e14c19befcf8ce8341621b1c19689` these two helper windows were already owned by foundation and assets respectively, and the new priority intervals had no overlap among 131,321 registered windows.

`comparison.txt` gives raw disassembly for the linked target and unplaced Rust code. `records.json` includes file offsets, exact FDE and LSDA records, call sites, raw differing offsets, real relocation symbols, data comparisons, placed hashes and controls. All 28 fields per body have width four and RELA addend -4. Placement writes the signed displacement from the end of that field to the declared destination. No stack operand, branch or immediate is rewritten outside these fields.

- Eight PLT32 direct calls resolve to the priority-error drop at `0x57e1600` three times, the dex error drop at `0x44e0810` twice, deque binary search at `0x45547e0`, decimal scaling at `0x3c4b280` and unwind resume through `0x63f0a50`. The two compiler-generated deque symbols alias the same full section. The verifier checks the ELF aliases and the final PLT import.
- Seven GOTPCREL fields use verified RELATIVE slots for fallback price `0x64e7168`, quote `0x64e7810`, unsigned wide division `0x64dfaf8`, ceil `0x64e7858`, option failure `0x64df830`, result failure `0x64df6a0` and panic in cleanup `0x64df4c0`.
- Thirteen PC32 fields cover nine floating-point constant references, the 43-byte result diagnostic, two source locations and the error vtable. The constant values and diagnostic bytes compare directly. Vtable shape and drop/debug targets are checked separately. The target locations identify `l1/src/spot_meta.rs` line 119 column 33 and `l1/src/dex_registry/clearinghouses.rs` line 11 column 29. The independently authored source locations differ. Their roles are checked from the source lines and ELF metadata. External diagnostic paths, vtable implementations and the full node error payloads remain outside the byte claim.

## Reconstructed behavior

The inferred calling convention has the 112-byte result address in RDI, bid in ESI, asset in RDX, price in RCX, executed or remaining lots in R8 and the exchange in R9. The optional special token begins at exchange `+0x80`. A missing value returns tag `0x10a`. The token prices at `+0x318` support a ring deque and a B-tree. A missing price falls back to token decimal scaling. The two layout variants select their clearinghouse vector at `+0x7c0` or `+0x1330`, index by unsigned asset division by 10,000 and use a `0x510` stride. The quote token is at `+0x58` within the selected record.

The unsigned price-times-lots product must fit below i64::MAX. Overflow or equality with that upper limit returns `0x154`. The conversion check rejects values at or above `0x68db8bac710cc` with `0x6d`. Below the bound it multiplies by 100 before quote conversion. The 128-bit product of that quote and the special token scale is divided by its nonzero price with ceiling. A result too large for a u64 or a bid fraction exceeding 1.01 returns `0xb6`. The successful amount is the ceiling of this integer converted to f64 times the bid divided by 100,000,000, evaluated in the explicit source order. It clamps to the unsigned range and returns tag `0x1a2` with the amount at `+8`. The nonfinite fallback is observable only under fault injection in this packet. The maker-side caller separately converts charge errors into a present zero.

`lib.rs` keeps the dex and priority diagnostic drop sites separate. The inactive payload variants and unread spans describe only layout constraints. Both special-token lookup and the checked notional use ordinary Rust option operations. Finite-value checking before clamping, by-value lookup-key lifetime and the checked product followed by the stricter conversion limit were needed for this code generation. The two spot boundary declarations remain external in the object build.

## Offline behavior and controls

`probes.py` interprets the actual priority, lookup, fallback, quote, scale, division, ceil and active diagnostic-drop paths. `fixture.rs` supplies independent Rust implementations of the two spot boundaries for the test build. The 1,492 paired inputs matched on status and all active success amounts over 518,578 interpreted instructions. They include 952 successes, 132 missing tokens, 48 invalid products, 32 conversion failures, 196 rate or wide-result failures, 128 token-bound panics and four invalid-dex panics. Inputs cover the two exchange layouts, contiguous and wrapped rings, empty, leaf and multi-level trees, quote currencies, absent prices, decimal exponents 0 through 19, integer overflow boundaries, fee fractions and saturation.

Each body visited 212 of 214 instructions in ordinary paired comparison. Two double-fault, two stale-index and two injected infinity controls were separate. Including those controls, each body visited 213 of 214 instructions and both destinations of every conditional branch. The remaining instruction is UD2 after a nonreturning diagnostic. Exception transfers in the interpreter use the actual call-site tables with controlled panic boundaries. This is offline cleanup evidence only.

Removing the zero error variant changed the compiler's success niche to `0x3d` and changed non-relocation bytes at `+0x347/+0x348` in each body. All 56 single-field destination shifts by eight bytes passed the narrow field-only comparison and failed the full placed comparison. All 14 single-byte instruction mutations changed observable behavior. The submitted `bodies.bin` contains just the two original Rust object sections in address order. The two new first-party windows total 1,914 bytes, of which 224 are relocation fields. This does not close the attached maker and constructor differences, the full error implementations, cross-crate linking or whole-node equivalence. The next question is which Rust ownership pattern produces the observed priority-error copy in each caller.
