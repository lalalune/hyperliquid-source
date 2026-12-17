# RE-001 #3925 | Vault creation address probes on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf` plus this packet and
`src/node115-vault-address/probes/`.
Boat could not traverse ancestor 82f5d4e3a23ea8bd5bbc52d02582083a94a23bf5.
The two source directories (crate and sponge dependency) have no tree diff
against available origin/main b7afab26968638c5f50e58fd5f8796fe725a398a.

RE-005-node115-vault-address-derivation supplies the frozen address and request
limits. RE-010-node115-vault-dispatch already reports the broad DEX/spot checks
and creator tags. RE-007-node115-risk-exchange-vaults-logic-byte-matches covers
the spot predicate. RE-001-node115-vault-create-context follows the handoff.
The existing crate stopped before all state probes. This change adds their
ordered decisions and the physical slot calculation, including the exact wrap
boundary. It separately checks the two other callers through their handoffs.
The original caller_address API, MessagePack encoder in lib.rs, incremental
keccak.rs and permutation-adapter path to node115-sponge-permutation/lib.rs
are unchanged in behavior. The adapter test includes the sibling test source.

## Observations

The verifier decodes six actual .eh_frame entries at focused index coordinates,
checks the CIE pointer encoding, disassembles complete extents and checks local
jump destinations against instruction starts. See offline.log for bytes and
addresses. The three caller FDEs each contain 363 instructions in 1794 bytes.

| Start | Derive call | State count / creator base | Indexed lookup | Handoff |
|---|---|---|---|---|
| 0x2bdd3b0 | 0x2bdd46e | 0x7d0 / 0xa18 | 0x24cd450 | 0x2c3c800 |
| 0x54a45a0 | 0x54a465e | 0x1340 / 0x1588 | 0x57f8ff0 | 0x5591200 |
| 0x54a4cb0 | 0x54a4d6e | 0x7d0 / 0xa18 | 0x57f8ff0 | 0x558f9e0 |

Compare aligned instructions through the call at relative +0x5fc inclusive.
Resolve calls and the RIP-relative flag load, check ten explicit state operands
(shift +0xb70 only in the middle body), otherwise require equal bytes. The
two differing direct calls are listed above. This compares target copies,
without comparing compiled Rust bytes or assuming equivalence of callees.

* Slot 0x64e7878 resolves to 0x46dba10. Result +2 supplies 16+4 bytes.
  After the amount checks the saved input at stack +0x50 supplies the
  separate creator copy at +0x80. NEG overflow on state +0xa18 selects
  the tree path. Its equal branch at 0x2bdd6a8 joins 0x2bdd72e.
* Otherwise the lookup at 0x2bdd6f3 returns AL and RDX. Bit 0 set or
  unsigned RDX >= [+0xa30] skips the mode check. Add [+0xa28] and
  subtract [+0xa18] once on unsigned >=. The dword at [+0xa20] plus
  0xd0 times that slot plus 0x18 selects word 0x81 for 2, else 0x18.
  Both exit to cleanup before any derived-key collision can win.
* At 0x2bdd7fc zero count skips, one compares bytes +0x80..+0x93,
  and larger counts use 0x4717440 then 0x3ee6740 (stride 0x98).
  The singleton combines two equality masks. MOVD zeros upper lanes, so
  the last four bytes also have to match for mask 0xffff. The loop advances
  by 0x510. After exhaustion slot 0x64e7880 resolves to 0x3bfcf60,
  using +0x58..+0x6b and indexed helper 0x3ee69c0 (stride 0x70).
  All three hit edges converge at 0x2bdd8b9, storing word 0x1e.

## Inferences and limits

Creator, mode, ring head, DEX and spot are inferred roles. The model assumes
valid ring metadata, successful initial state gate, normal flag path and
consistent indexes. It accepts a resolved tree result or indexed lookup
outputs. Synthetic status values test the bit predicate without asserting
helper reachability. DEX and spot inputs are logical key slices. Native
hashing, probing, allocations, panic paths, mutation and creation are outside
scope. Success reaches the handoff only. No execution of the capture, byte
registration, coverage or gate credit. The two additional callers are
function-map leads. The available main catalogue has no window containing
any of the three caller starts or the four assigned lead starts. The generic
0x3ee6740 helper already has a window.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Rust 1.95.0, Capstone 5.0.7. Run from root.

```sh
P=research/work-items/RE-001-node115-part-vaults-03-proof
make doctor
make verify
for m in src/node115-vault-address/{,permutation-adapter/,probes/}Cargo.toml; do
  cargo +1.95.0 test --locked --offline -j2 --manifest-path "$m" --target-dir work/v03-target || exit 1
done
python3 "$P/verify.py" >work/v03-replay.log
cmp "$P/offline.log" work/v03-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Proof of change: 10 original tests, three new probe tests and one separate
adapter test pass. The verifier builds the real crate and matrix.rs offline
and checks 2520 decisions against decoded tag immediates and an independent
rotation of five modes. It changes 49 0f 43 c4 to 49 0f 47 c4 in a private
copy and requires rejection after decoding, independently of digest checking.
Initial verifier drafts failed on an incorrect layout delta and opcode offset.
Disassembly showed +0xb70 and a REX prefix before 0f 43. Both are corrected. An initial lib.rs edit failed make verify because RE-005 pins it. The file was restored. The new probes crate depends on the untouched parent by path.

Runtime logs: tests.log and offline.log. Static reference only. Full repository
suite and integration are left to the coordinator.
