# RE-011 · Quoted hexadecimal archival wei values

- Component: HyperEVM archival JSON serialization.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. Addresses are original ELF virtual addresses and FDE ends are exclusive.

The [wei/user archive packet](../evm-wei-user-record-encoders-115/README.md) and [pretty transfer JSON packet](../evm-l1-transfer-json-path-115/README.md) modeled the surrounding record and left the `wei` scalar writer supplied. The first caller passes the literal `wei` at `0x22eab6f`, calls the value writer at `0x22eabc1`, and marks the value written on success. The second caller reaches the same value writer at `0x22ea9d0`.

The writer at `0x29fed00..0x29fee0e` formats the four-limb value, writes a double quote at `0x29fed64`, passes the resulting text to the shared escape writer at `0x29fed77`, and writes the second quote at `0x29fed89`. None of the prefix or lowercase digit bytes need escaping on this path.

The callback at `0x29fcd50..0x29fcefc` selects the 64-bit loop when limbs 1–3 are zero and the 128-bit loop when limbs 2–3 are zero. The wide loop selects the highest nonzero limb at index 2 or 3, computes its leading-zero count, and extracts the significant nibbles from most to least significant across the four little-endian limbs. The small and wide paths use the same digits at `0x455d40`, `0123456789abcdef`. The small loop emits one digit even for zero. All lower limbs retain their zero nibbles when a higher limb is present.

The wrapper passes descriptor `c1 20 00 80 60 00` at `0x6021e2`. The `c1` format entry loads the explicit flag word `0x60800020` and supplies no width operand. The numeric formatter at `0x167e9d0` tests bit `0x800000` to enable the prefix. The callback supplies the two-byte `0x` prefix through either `0x6021e0` or `0x4790cd`. The flags specify neither a plus sign nor additional zero padding. Thus zero is `"0x0"` and the first 129-bit value is `"0x100000000000000000000000000000000"`. This leaf covers a distinct four-limb archive value boundary. Existing fee-history quantities accept only `u128`, and the raw byte hex writer preserves every input byte.

## Reproduce

```sh
python3 -B research/work-items/RE-011-node115-archive-wei-quoted-hex/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/evm/Cargo.toml
python3 -B research/work-items/RE-011-node115-archive-wei-quoted-hex/compare.py
```

The [native windows](windows.txt) bind the key and both callers, dispatch and nibble examples, library formatter flags and two relocation slots. Six indexed FDEs, 16 byte anchors and ten RIP-relative edges match. Twenty-six local mutations fail selected checks. The independently written Rust caller emits the archive scalar through `evm::archive::write_wei_json`. Its output matches Python big-integer JSON expectations across 2,815 cases, including zero, each one-bit transition, and random inputs of all four widths. A separate Rust 1.95 compiler experiment matches the alternate-hex descriptor and distinguishes plain hex, decimal and padded hex controls. The flag descriptor alone leaves hex case to the callback, so the lowercase digit table is verified independently.

Python 3.14.7, Apple LLVM objdump 21.0.0, and Rust 1.95.0 were used on arm64 macOS. Only the host-authored formatter and compiler probes run. This packet covers successful output for supplied archive values. Full record assembly, I/O or allocation failure, and any state or canonical checkpoint equivalence remain outside its scope. No component gate changes.
