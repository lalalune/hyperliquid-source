# RE-002 · Rust Result cleanup with a serde_json error

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Two complete FDEs | Unmasked equal | Equal outside ELF relocations | Relocation-qualified | Raw exact |
| --- | ---: | ---: | ---: | ---: |
| [Earlier same-size candidates](../RE-002-i3929-harness-same-extent-census/) | 148 / 186 | 144 / 146 | 0 | 0 |
| [Recompiled Rust](src/main.rs) | 150 / 186 | 146 / 146 | 2 | 0 |

Every new byte is compiler output. The [source archive](bodies.bin)
concatenates three complete 93-byte STT_FUNC sections with their original
zero placeholders. All ten ELF RELA fields remain unresolved. Four bytes
inside those fields happen to be equal.

## Why the earlier template failed

Both earlier `Result<serde_json::Value, serde_json::Error>` candidates use
5 as the low byte of a niche discriminator at offset 6. The low bytes in
the two measured functions are 13 and 20. Those are literal instructions.

In a minimal JSON round trip with serde_json 1.0.154 and the existing
[allocator fixture](../RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs),
make three representative Rust enums with a collection payload variant
and 1, 13 or 20 unit variants. Take the addresses of all corresponding
payload and result destructors and compile with Rust 1.95.0, ThinLTO and
one codegen unit. The probe exercises unit and owning variants, invalid
input, an I/O error and valid JSON. Only the probe tests execute.

- At `0x1d9a920` only layout B with 13 unit variants matches outside
  relocation fields. Its payload call points to a 789-byte FDE at
  `0x1db36f0`.
- At `0x1d9b0d0` only layout C with 20 unit variants matches outside
  those fields. Its payload call points to an 82-byte FDE at `0x1db40e0`.
- Both call a 242-byte function at `0x1daeb80` on the error path, use
  GOT slot `0x64df4a0` twice and call PLT entry `0x63f0a50` while
  unwinding. The verifier decodes these destinations after comparison
  and leaves all compiler operands untouched.

## Checks and limits

Each chosen template qualifies at a unique complete same-size .text FDE.
The [report](comparison.json) retains the prior mismatch and all three
probe comparisons for both original IDs. Layout A is a negative control.
Require rejection after flipping a bit at every literal position
(146 checks), omitting each of ten fields and shifting the two starts by
one byte in both directions. Each new layout preserves the original
candidate's ELF field list.

Keep these as Rust core cleanup routines. The payload probes do not
identify the original Rust types. Their own destructors, the allocator,
the compiler's linked addresses, the original package graph and the
complete ELF match all remain open.

## Reproduction

Use the vendored source tree and Rust 1.95.0. The [offline log](offline.log)
contains two separate locked builds, test output and static comparisons.
The verifier reads the authenticated ELF without executing it.

```sh
set -e
p=research/work-items/RE-002-node115-json-result-niches
(cd "$p" && sha256sum -c MANIFEST.sha256)
for pass in 1 2
do
  out=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$out"
  python3 -B "$p/rebuild.py" --objects "$out/target/x86_64-unknown-linux-gnu/release/deps"
done
```
