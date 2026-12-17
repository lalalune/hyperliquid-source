# RE-015 #3909 | Additional location lookup selected by AwsName

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `22c136c024d583586506aed02c782544d0a8651d` plus this packet
and the two critical_location test files. All addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: [Rust and crate identity checks](tests.log) passed on Boat Linux AMD64.
Default features emit an existing unused import warning for read_aws_name_fallback.
The exact replay commands from the repository root are

```sh
p=research/work-items/RE-015-node115-part-constants-04-proof
make doctor
make verify
python3 "$p/verify.py" >work/c04-replay
diff -u "$p/offline.log" work/c04-replay
CARGO_TARGET_DIR=$PWD/work/c04target cargo +1.95.0 test --offline --locked -j2 --manifest-path src/global-constants/Cargo.toml --test critical_location
CARGO_BUILD_JOBS=2 python3 -m unittest tests.test_constants_crate_identity_115
rustfmt +1.95.0 --edition 2021 --check src/global-constants/tests/critical_location.rs
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The [prior selector](../RE-015-node115-constants-lazy-selectors/critical-location/)
covered all 79 spellings and the default but stopped at dispatch for Rust tests.
The new independent Rust test module reconstructs the key hash and tests 11
length boundaries on the selected branch. The verifier builds that same source
with rustc 1.95.0 -O and compares 258 lengths times four field values against
a scalar interpreter driven by the authenticated instructions.

Runtime logs: [offline.log](offline.log) records the FDE digests, selected
Capstone Intel disassembly, comparison and negative control from
`python3 research/work-items/RE-015-node115-part-constants-04-proof/verify.py`.
Only independent Rust runs. The captured ELF is read as data.

## Observations

* The verifier reads both .eh_frame records directly using the indexed
  PC-relative starts and ranges and checks complete linear decoding.
  At 0x150a1c6 the GOT load resolves to 0x64f06c0. After the flag bypass,
  ready and returned Once paths bound the +72 byte at 18 before BT with
  0x4e221. The seven selected tags reach the call at 0x150a208 with
  RSI = owner + 0x160 and RDX loaded from stack + 0x1e0.
* In 0x1554dc0..0x15550e7, R12 and R14 receive the pointer and length.
  Short paths split at 4, 8 and 17. Above 16, paired 16-byte blocks feed
  separate multiply/fold accumulators. An odd block exchanges their roles.
  The final 16 bytes overlap earlier input when length is not a multiple
  of 16. At 0x1554eeb a zero-extended dword from key +16 enters the mix.
  At 0x1554f18 RBP holds the rotated result and RAX its high seven bits.
  The probe compares the dword and length before a byte comparison
  (0x1554fc5 via R8, slot 0x64df9f8 resolves to bcmp).
* Static paths from 0x1554dce through the shift include the out-of-line
  0..3 path at 0x1555081. All 89 distinct instructions in those spans
  were visited. Key byte i is (197*i+123) modulo 256. Fields are 0, 1,
  0x80000000 and 0xffffffff. All 1,032 pairs agreed without masking.
  Mutating the decoded input copy at 0x1554f0d from ROL 20 to ROL 21
  changes the empty key, field zero result. An initial verifier run stopped
  at length 17 on unset R9. Modeling XOR R9D,R9D as a zeroing write fixed it.

## Interpretation and limits

The extra location table and seven-bit control tag are inferred from this
caller and probe. No source field name, UTF-8 requirement or alert semantics
are assumed. The model stays with the integration consumer to preserve the
pinned production CGU. Default builds use the chain-name and spot-mark path
codecs and local JSON model. Optional serde, serde_json and strum are outside
this focused dispatch run. The separate 0x2e11b00 guard already has a Rust
model and does not feed this lookup.

No new registerable whole FDE, compiler identity, progress gate or runtime
claim. The evaluator covers these scalar paths and valid synthetic descriptors
only. Next compare probe collisions and reserve behavior after 0x1554f18.
