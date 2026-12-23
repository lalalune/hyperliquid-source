# RE-009 #3923 · Present value of ABCI field `i`

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `7f21f18d2f`. All addresses below are ELF virtual addresses.
Static analysis and independent tests only.

## Observations

The [field adapter](../RE-009-i3923-abci-rmp-serde-wave8/) at 0x5674ef0
was measured with a stand-in containing a Boolean at +8. That caller alone
did not identify the present payload. The named path passes one byte
at 0x929283 (`i`) to 0x57cf860. At 0x5674f30 it compares the byte at
+8 against 2. Equality appends 0xc0. The other arm restores the frame
and jumps at 0x5674f7b to 0x52f01e0.

The complete child FDE [0x52f01e0, 0x52f0559) loads a word at +0 and
a byte at +8. It starts a two-element tuple (0x92 at 0x52f0230) unless
the bytes mode at +12 equals 2. The call at 0x52f0269 goes to 0x5322a70.
The latter matches the unsigned 64-bit tuple element from this same build.
The second element ORs the byte with 0xc2 at 0x52f0337 and passes the
marker to 0x57d0b20. The tuple ends at 0x52f0363 via 0x5324f50.
The extra array length and unsigned writes are consistent with the
rmp-serde fallback from a pending byte buffer. They do not imply a
third logical element.

## Implementation and comparison

[model.rs](model.rs) instantiates `Option<(u64, bool)>` under a field named
`i`. An additional generic consumer uses the three vectors of pairs from
the [oracle model](../RE-008-alt-state-type-decoders/harness/state/l/src/oracle_hip3.rs).
This provides other tuple uses during ThinLTO. It does not establish where
the optional field occurs in a Rust source tree or the original names of
its members. Only the rmp-serde `serialize_some` monomorphization receives
a new window, classified as a vendored dependency reached from ABCI.

The full rustc STT_FUNC is 889 bytes. Raw equality is 846/889.
All 837 bytes outside ten PLT32 and three GOTPCREL fields agree.
Each excluded field is four bytes with addend -4. All 13 calls agree
with the expected instruction, symbol role and effective destination.
The three indirect calls use the same RELATIVE slot 0x64df4a0 to
0x635de30. The PLT at 0x63f0a50 imports `_Unwind_Resume`. Placing the
fields at those observed destinations yields 889/889 equal bytes.
This checks those bindings without recovering the linker's placement.
Only this body qualifies among all 27 same-length #115 FDEs.
CIE, CFI, LSDA and five call-site records agree with the object after
binding `rust_eh_personality` to the observed 0x5cad7b0.

[census.json](census.json) records both frames, the raw difference
offsets, every field and call, helper comparisons and two alternate
builds. [bodies.bin](bodies.bin) contains the unmodified object bodies
in order. The matching body starts at 0. With four consumer units the
body at offset 889 is 867 bytes. Changing the first element to i64
produces 352 bytes at offset 1756. Replay checks two fresh builds,
rejects a bit flip at each of 837 fixed positions, detects all 13
redirects even when masked comparison passes and rejects a shortened FDE.
The Rust tests cover nil, both Boolean values, the unsigned integer
encoding boundaries through u64::MAX, named, compact and forced bytes
modes, and every insufficient output length for a 12-byte compact value.

## Reproduce

Use Linux x86-64, rustc 1.95.0 with LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. [run.sh](run.sh) uses the two
existing harness lockfiles pinned in the census with offline Cargo.
[build.sh](build.sh) specifies the rlib and six-unit ThinLTO consumer,
edition 2021, checked overflow, opt-level 3, v0 symbols, serde 1.0.229,
rmp 0.8.14, rmp-serde 1.3.0 and tikv-jemallocator 0.6.0.
Only the independent tests execute. Test elapsed time is omitted.
Run from the repository root.

```sh
p=research/work-items/RE-009-node115-abci-optional-pair
rustfmt +1.95.0 --edition 2021 --check "$p"/*.rs
bash "$p/run.sh" >work/optional-pair.log
diff -u "$p/offline.log" work/optional-pair.log
python3 -B tests/test_abci_optional_pair_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x52f01e0 --stop-address=0x52f0559 artifacts/node/115/hl-node
```

Initial recording used `run.sh --write`. The replay permits changes to
rustc path-derived symbol hash suffixes following the existing comparison
in [measure.py](../RE-009-node115-abci-action-envelope/measure.py).

## Limits

Five direct helpers match in this build outside their own relocations.
The unsigned writer spans 1,966 bytes against 405 at 0x57d00b0 and the
tuple end spans 504 against 489 at 0x5324f50. The existing
[encoder](../RE-002-node115-rmp-encode-link/) and
[external-slot](../RE-002-node115-thinlto-external-slots-link/) packets
measure these separately. No helper, adapter or oracle credit, no
whole-ELF comparison and no gate change. Which enclosing ABCI record
uses this optional pair and what are the two fields called?
