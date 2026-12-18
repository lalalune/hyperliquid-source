# RE-010 #3925 | Vault and deposit result cleanup

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs throughout. Static analysis on 3de8d09e1d. Can we distinguish
the two 938-byte iterator destinations and place the destructors with
their complete target bodies withheld?

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc
1.95.0 (59807616e). From repository root, use the unchanged, locked
RE-001 DepositOutput workspace for both builds. Its release profile uses
opt-level 3, ThinLTO, overflow checks and 256 codegen units for l1.
The two executables are ELF inputs only. No captured or probe execution.

```sh
set -e
p=research/work-items/RE-010-i3925-vaults-drop-placement
d=research/work-items/RE-001-i3925-vaults-deposit-output-drop
for packet in "$p" "$d" research/work-items/RE-001-i3925-vaults-vault-drop-glue; do
  (cd "$packet" && sha256sum -c MANIFEST.sha256)
done
# If the locked crates are missing from the cache
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$d/harness/Cargo.toml"
export RUSTFLAGS="-C save-temps" CARGO_BUILD_JOBS=4
for i in 1 2; do
  export CARGO_TARGET_DIR=$PWD/work/v13/b$i
  cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$d/harness/Cargo.toml"
done
python3 "$p/check.py" work/v13/b1 work/v13/b2
```

The run used the locked fetch after the first offline attempt lacked
autocfg 1.5.2. The executable hash can depend on build paths. Replay
requires identical linked images within the pair, equal extracted
objects, slots and labels, and exact regenerated records and placed bytes.
Initial capture added `--write`. Use `--register` then `make catalogue`
for the registry. The six prior candidates remain nested in their original
windows. No other copy or helper is registered here.

## Observations

| Complete .text FDE | Object equal | After placement | Fields |
| --- | ---: | ---: | ---: |
| 0x30253c0..0x302552f | 338 | 367 | 8 |
| 0x34aa630..0x34aa79f | 338 | 367 | 8 |
| 0x3d09140..0x3d092af | 335 | 367 | 8 |
| 0x3f37f80..0x3f380ef | 335 | 367 | 8 |
| 0x44e0b60..0x44e0ccf | 335 | 367 | 8 |
| 0x44e1250..0x44e13bb | 327 | 363 | 9 |

Six previously relocation-qualified windows, 2,008 of 2,198 bytes
equal before placement, 2,198 after, no residual masks. The five Vault
FDEs share one compiled input. Each disjoint address is counted once.
No additional physical coverage. The control constructor 0x44ae320
(1,253 bytes) calls the fifth Vault destructor at +0x334 and +0x4d2
and the deposit result destructor at +0x49f. Its own comparison remains
relocation-qualified.

* The linked probe uses a separate 139-byte BTreeMap drop in the Vault
  cleanup path. Its only direct call selects one of the two dying_next
  symbols also called from the destructor. The target expiry sweep
  0x3be8660 calls one 139-byte FDE and one distinct 938-byte FDE three
  times. The former calls the latter. This selects 0x3935f50 and
  0x39094e0 for the child set. The 139-byte body agrees after moving
  the single call. See RE-010-node115-agent-expiry-partial for the sweep.
* The follower collector 0x3dd3680 from RE-001-i3925-vaults-follower-demotion
  independently gives five calls to 0x3913600, one sdallocx GOT slot,
  three panic_in_cleanup GOT references, two _Unwind_Resume PLT calls
  and an indirect personality reference from its CIE. The GOT and
  personality slots carry R_X86_64_RELATIVE. The six dependency bodies
  in records.json were checked directly against the registered binaries.
* The 24 object PC32 entries give label offsets relative to the start of
  DepositOutput drop. Searching every four-byte aligned position in
  .rodata for the full relative vector yields only 0x7d0004. Changing
  the final label rejects all candidates.
* With all six target bodies zeroed, the same independent inputs predict
  all 49 fields. The verifier binds the object symbols, offsets and
  addends to the two original RE-001 packets. It writes signed
  destination + addend - field VA into the empty four-byte PC32,
  PLT32 or GOTPCREL fields. Every raw body is unique in .text. Wrong
  iterator assignment, each single wrong placement, shifts, truncations
  and a bit flip at each byte fail equality. See offline.log and records.json.
* The linked FDEs agree after placing the CIE backlink, start and, where
  present, LSDA pointer at their target metadata addresses. The CIEs
  agree after placing the indirect personality pointer to 0x64efa28
  (rust_eh_personality at 0x5cad7b0). For each Vault copy the 23-byte
  call-site table, header, action and terminating filter agree over
  33 bytes. DepositOutput has no LSDA. Metadata locations are observed,
  not predicted by a complete link.

## Inferences and limits

The follower and child roles use the collector and expiry interpretations
above. The source type of layout twins remains uncertain. Four other
363-byte masked hits have separate callers and remain outside this claim.
The harness follower iterator is 958 bytes against 938, and its 938-byte
child iterator differs at 766 positions outside its own relocation fields.
Separate foundation rebuilds cover these helper addresses. A single
integrated build, transitive helper closure, dynamic unwind provider,
component denominator and whole-ELF identity remain open. No vtable
relocations occur in these bodies. No gate change.

Next compare the constructor's deposit GOT edge and literal pair with
independent readers, withholding the constructor fields.
