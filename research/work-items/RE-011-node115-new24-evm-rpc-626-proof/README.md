# RE-011 #3922 · Exact JSON control escapes in the EVM RPC helper

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base and prior evidence revision `00efe93c37332eb1bddaae5e4ee298a6e3a2415a`.
Worker new24-evm-rpc-626. Does the public Rust string serializer emit the
same bytes as the serializer called from the error-data path?

## Scope and observations

The assigned crate has no external dependencies. lib.rs reexports result.rs.
Only result.rs changes, adding two short escapes and a regression test between
neighboring long escapes. This packet adds the comparison driver, verifier,
raw log, manifest and replay notes. No registration or gate change.

The seed search yielded no matching address or crate name. The RE-011 mapped
inventory identifies the fork. The catalogue assigns the rpc_err comparison
to foundation / vendored-crates. The [caller study](../RE-002-node115-dep-forks-reth-rpc-server-types-proof/)
already traces 0x5bdd40e and absent versus present data. The
[JSON study](../RE-002-node115-deps-wave-json-version/) already matches
the 624-byte formatter. Here the test connects its data to the current crate.

All addresses are unbased ELF VAs. [offline.log](offline.log) records three
actual FDE ranges, full instruction consumption, local jump checks, selected
instruction bytes and resolved RELATIVE slots. Static analysis only.

* The [wave 5](../RE-002-i3929-zforks-byte-matches-wave5/) independent
  rpc_err object slice at offset 737 and the target at 0x5bda990 are each
  hash checked. Recomputed 261/301 raw equal, 245/245 outside 14 recorded
  four-byte relocation fields. The log gives all field offsets and destinations.
  This is the earlier object, separate from today's behavioral build.
* Non-null input passes through 0x5bdb900 then 0x5bda010 at 0x5bda9cf.
  The latter requests 128 bytes and calls 0x5bdad70 at 0x5bda06b.
  The outer call at 0x5bdaa0f reaches 0x5bdbdd0.
* Byte indexing at 0x5bdadd2 uses slot 0x64e13d8 pointing to 0x946dcc.
  Zero skips escaping. Tag 0x75 takes the six-byte path using digits
  at 0x946ecc through slot 0x64e13e0. Other nonzero tags write 0x5c
  and the tag at 0x5bdae80 and 0x5bdae85. Entries 8 and 12 are 0x62
  and 0x66. Opening and closing quote stores use 0x22.

## Interpretation and tests

verify.py models these stores from target data. check.rs calls the actual
Rust API. The baseline comparison compiles the original result.rs by itself.
Only backspace and form feed differed among 128 ASCII inputs. Both prior
spellings decode correctly but differ bytewise. The revised lib.rs build
matches 16,524 cases including every ordered ASCII pair, mixed UTF-8,
127/128/129 output bytes and six present rpc_err payloads including empty
and all byte values. Absence is checked separately. Changing entry 8 to
0x75 in a private table copy makes exactly the 261 affected cases fail.

The rpc_err input to this serializer is prefixed hex, which cannot contain
either control. The fix concerns the exported general helper. No changed
revert wire behavior or other native caller consuming these controls is
claimed. The driver is a behavioral test, with no new machine-code excerpt
or compiler identity claim. Helper identities, unwinding and allocation
equivalence remain outside this test. Next trace other string callers to
establish which can supply non-hex text. No new registerable window.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7 x86-64 Intel detail, pyelftools 0.32,
rustc 1.95.0 (59807616e), edition 2024, opt-level 3 and overflow checks.
The baseline commit must be available locally. Initial make doctor and
make verify passed. Exact rebuild readiness remains false.

```sh
P=research/work-items/RE-011-node115-new24-evm-rpc-626-proof
cargo +1.95.0 test -j2 --offline --locked --release --target-dir work/626cargo --manifest-path src/reth-rpc-server-types/Cargo.toml
python3 "$P/verify.py" > work/626replay
cmp work/626replay "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
