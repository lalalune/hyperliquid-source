# RE-011 #3922 EVM RPC array fractions

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 02dd57bde7593d5b30ee6c08a89b2bbd5441a439 stopped at Integer::Decimal.
The change in src/node115-raw-hex-decoder/src/item.rs and item/decimal.rs
continues through fraction conversion or exponent dispatch.

## Reproduce

From repository root on Linux x86-64, static target reads only. Tool versions,
three readelf FDE bounds, hashes and complete objdump Intel bytes are in offline.log.
The probe links the independent crate at rustc opt 0 and 3 using the sibling
string-buffer-words/check.py build routine.

```sh
p=research/work-items/RE-011-evm-raw-forward-115/array-fraction-scale
python3 "$p/check.py" >work/fraction.log && diff -u "$p/offline.log" work/fraction.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --manifest-path src/node115-raw-hex-decoder/Cargo.toml --locked --offline --target-dir work/i3922
```

## Evidence

ELF VA 0x170582a calls 0x1700040, whose jumps at 0x1700158/167 enter
0x16ffcf0. The point branch at 0x16ffdb9 advances [rsi+40]. EOF and
a nondigit before any accepted digit select 5 and 13 via 0x16ffc80.
At 0x16ffe00 the limit is floor(u64::MAX/10) with a last-digit cutoff
of 5. Each accepted digit decrements r8d. The indirect call at 0x16fffd5
resolves through 0x64e1338 to 0x5c52460, which consumes further digits
without modifying rcx or r8d. E/e remains unread for 0x1700420 or
0x5c515f0 respectively. Both conversion paths use the relative pointer
at 0x64e1330 to VA 0x945558. All 309 doubles agree with independently
rounded integer powers. The loop divides by 1e308 before residual scaling.
The sign bit is applied after division. We interpret this as a floating
invalid-value payload via the prior item-slot mapping.

## Results and limitations

5,237/5,237 cursor and result projections per build, including all byte
suffixes at three positions, truncation boundaries and signed underflow.
Both cursor and payload changes were distinguished. The first Python oracle
omitted residual division (2.718 gave 2718), corrected against 0x16fff74.
Four Cargo tests passed. No target execution, masks, compiled comparison,
registry request or gate. Error allocations and scale-underflow panic ABI
remain open. Next trace exponent signs, overflow and cursor at 0x1700420.
