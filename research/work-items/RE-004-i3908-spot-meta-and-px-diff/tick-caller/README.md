# RE-004 #3908 · Spot fixed-tick caller and its direct probe

Assets, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ec6594e7ea0c0ac4826383aaeef96d750f2ff0be. Independent MIT Rust.
Observed code agreement under explicit symbol placement. Layout names inferred.

## Reproduce

From repository root on Linux x86-64 with work/ present

```sh
P=research/work-items/RE-004-i3908-spot-meta-and-px-diff/tick-caller
python3 -B "$P/compare.py" --emit > work/tick.log
cmp work/tick.log "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked -q --manifest-path src/node115-assets/Cargo.toml
```

Change types: non-ui
Test results: 24 asset tests passed. Two standalone rustc objects identical.
Runtime logs: offline.log contains versions, flags, hashes, complete raw
bytes, differing offsets and every relocation. No captured code executed.
Proof of change: RE-004-node115-wave20-fp-l1-census reported 71/120 B.
Private non-inlined functions plus an address-taken probe preserve the
reference argument and direct call. The library experiment instead gave
181 B with an indirect probe call. No Cargo dependencies for the harness.
The hash comes from src/node115-u64-key-hash/lib.rs.

## Comparison and registration proposal

ELF VA ranges from .eh_frame, checked against whole object symbols and
sections. See ../fixed-tick-index/offline.log for instruction boundaries
including all returns and terminal panic calls. ../indexed-spot-pricing
documents both incoming slot users at 0x64e6a78. The caller checks the
pair, loads the base at stride 32 and returns zero or 1000. Multi-row
lookup calls 0x47172c0 and 0x3ed2180 then checks the returned row again.

| Range | Raw equal bytes | Relocations | Placed equal |
|---|---:|---:|---:|
| 0x3d1a200..0x3d1a2b4 | 158/180 | 6 | 180/180 |
| 0x3ed2180..0x3ed2274 | 212/244 | 8 | 244/244 |

Before placement 0 raw equal, 2 relocation-only, 0 unmatched functions.
After placement 2 raw equal, no masks. Each signed displacement is
destination minus operand VA minus four. Compiler location references
map by failure site to verified original path suffix and coordinates.
GOT slots verified through RELATIVE entries. Flipping each operand or
first opcode independently failed equality (16 controls).

Controller candidate only for assets 0x3d1a200, generated placed.bin offset 0,
180 bytes, source and target SHA-256
`9395df48861467621f8b8e949f38789fd4124c59546a130b9bc52cee0850ec9e`.
The probe already belongs to the indexmap dependency window. No duplicate
credit or gate. Local location data differs. Hash code, panic bodies,
allocation ownership and whole ELF remain open. Next test the actual
compiled caller on aligned reverse buckets and boundary failures.
