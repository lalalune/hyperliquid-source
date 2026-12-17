# RE-011 #3922 — Decimal and exponent conversion in error data

evm-rpc Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 69d575b70f676fac6da37c07f2733f23675a2c01. Independent MIT Rust in the existing locked crate.

## Reproduce

From repository root with Python 3.12, Capstone, GNU binutils and rustc as recorded in offline.log. Only static ELF reads and offline local builds and probes.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/raw-decimal
python3 "$d/replay.py" >work/replay3922 && cmp work/replay3922 "$d/offline.log"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Historical integer results can be replayed separately. The absolute checkout path affects linked bytes. The original VM root is /home/user/project. archive-unmapped.log preserves both differing compiler rows from the scratch archive, with the same case outputs. Remapping only the build path in the temporary replay reproduced the entire original log.

```sh
old=${d%/*}/raw-integer
z=$(mktemp -d work/history3922.XXXXXX)
git archive ba6214099d37c8e4ef46e24805f8741f654a2f5c "$s" "$old" | tar -x -C "$z"
mkdir "$z/work"
ln -s "$PWD/artifacts" "$z/artifacts"
(cd "$z" && python3 "$old/replay.py" >work/result)
sed -i "s|'rustc','--edition|'rustc','--remap-path-prefix=$PWD/$z=/home/user/project','--edition|" "$z/$old/replay.py"
(cd "$z" && python3 "$old/replay.py" >work/remapped && cmp work/remapped "$old/offline.log")
```

## Evidence

Change types: non-ui

Proof of change: raw_number.rs previously stopped at Unsupported for decimal or exponent suffixes. The existing raw-integer probe now passes them from recursive arrays through the buffered RPC error sequence and first-key RawValue map. Payload encoding is unchanged.

Runtime logs: offline.log records ELF VA FDEs, code bytes, RELATIVE slots, compiler rows and corpus hashes. Decimal dispatch at 0x16ffdb9 consumes a point. Missing digits take 5 at EOF or 13 at next byte. Digits incorporated into rcx decrement the exponent at 0x16ffe33. Fraction overflow through slot 0x64e1338 reaches 0x5c52460 which skips digits without changing the exponent. Integer overflow instead calls 0x5c50e60 at 0x5c51d26. At 0x5c50ee0 this retries fractional fit even after dropping integer digits. For 18446744073709551616.0e23 it accepts the zero, moving the power from 24 to 23 and changing the rounded result by one ULP.

Direct calls 0x16ffd34 and 0x16ffe81 enter 0x1700420..0x17006a8. The overflow paths use the corresponding 0x5c515f0 body. Both consume an optional sign and accumulate against i32::MAX. At 0x17004c0 the cursor already includes the offending digit. Slot 0x64e1348 reaches 0x5c525c0. Positive overflow with nonzero significand takes tag 14 immediately. Otherwise the helper consumes remaining digits and returns signed zero. In-range exponents combine with saturation at 0x1700531. Large negative exponents divide in 308-place steps before the final table division. A zero intermediate ends the loop.

## Implementation and comparison

Test results: 27 Rust tests and three Python regressions passed. Repeated replay identical. Both builds agreed on 179909 cases each with an independent regex and wide-integer static model. Includes the previous 79688 input stream with decimal expectations updated, five ASCII pair sweeps, nested limits and subnormals. Delaying the exponent range error changed 364 outputs. Ignoring fractional restart changed 1440 of 6600 directed cases. make verify passed. make catalogue-check reported stale shared README.md.

## Results and limitations

Unmasked linked integer symbols 1335 and 649 bytes differ from 391. Exponent symbols 1184 and 389 differ from 648. No placements or gate requested. Shared JSON dependency inferred. No ABI, formatting, allocation, panic, multi-gigabyte signed-counter or whole-ELF closure. Next trace raw strings through 0x1701436 and connect to the existing string projection.
