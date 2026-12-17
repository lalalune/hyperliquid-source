# RE-002 #3929 · reth-rpc-eth-types receipt prefix on #115

Linux x86-64, ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. All addresses are link-time VAs.
Only this packet changes. Run from the repository root with the FDE index present.

```sh
p=research/work-items/RE-002-node115-dep-forks-reth-rpc-eth-types-proof
python3 "$p/verify.py" >work/depeth-replay.log
diff -u "$p/offline.log" work/depeth-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: make doctor and make verify passed on the base. The replay builds the independent MIT Rust model with rustc +1.95.0, checks five boundary projections and a checked overflow, and compares the optimized object to static ELF instructions. Only the new model tests execute.
- Proof of change: [receipt selection](../RE-011-evm-receipt-selection-115/README.md) traced selected gas. This adds the adjacent checked prefix sum, its second caller, overflow edge, builder input and a compiled comparison.
- Runtime logs: [offline.log](offline.log) records FDEs, relocations, paired instructions and all three rejected byte mutations (field displacement, carry destination and conditional move).

## Observations

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) lists two files. The [build record](../RE-002-build-provenance/provenance-115.json) gives two directory occurrences starting at file offset 0x4421f2. Both agree with .rodata. Four R_X86_64_RELATIVE locations yield five LEAs in three FDEs. The two fee_history.rs functions account for 737 and 8013 bytes, and the utils.rs host accounts for 848. This reproduces the 9598-byte host sum in the [closure audit](../RE-002-i3929-zforks-closure-and-license-audit/README.md). It does not assign all host bytes to the fork or independently certify the earlier 701/701 masked collector comparison.

Calls at 0x294d1dd and 0x2a27cf5 use slot 0x64e2248 targeting 0x171f7e0. On the arm through 0x171f920, R8 and R9 supply row base and count via R13 and RBP. The context word at RDX+0x40 limits a 40-byte walk. Either zero input takes 0x171f9a8. Otherwise the loop sums row +0x10 into RAX and tests carry before advancing. Carry reaches 0x171fa94, loading utils.rs 19:13, then slot 0x64df520 resolves to 0x1681da0 with the addition overflow string. Normal exit loads the last visited +0x18 via next pointer minus 16. Unsigned borrow clamps the selected-minus-prior difference to zero. Builder 0x16c1830 receives the difference and sum at +0xc0 and +0xc8. It loads the latter into R9 and spills it at 0x16c1990.

## Interpretation and limits

The prior [fork analysis](../RE-002-node115-private-forks-provenance/README.md) suggests a log index and cumulative gas. The compiled model supports taking min(ordinal, count) earlier rows. Oversized ordinals and overflow are arithmetic controls only. Reachability from valid RPC inputs remains open.

Target [0x171f960,0x171f982) and [0x171f9ac,0x171f9b9) correspond to probe offsets [0x30,0x4e) and [0x52,0x5f). The verifier compares decoded operations with explicit register substitutions at live-range boundaries and maps three branch destinations. The carry jump is near in the target and short in the object. Both raw comparisons fail. No byte mask, whole-body match or registration candidate is claimed. Probe PC-relative location data and GOT panic reference remain unlinked. The prologue, cleanup, remaining builder behavior and transitive helpers are outside the comparison.

The compiler version agrees with inventory. Opt-level 3, x86-64-v3 and checked arithmetic are probe choices. No exact fork source, Cargo lock, feature set or private patch follows from these sites. Prior reth v2.3.0/v2.4.1 leads remain ambiguous. Fee line shifts of 270, 265 and 264 relative to the cited upstream coordinates cannot uniquely establish cache deletion. No upstream code was imported. No gates change.
