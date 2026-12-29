# RE-010 — Two-step address resolution at `0x2a8ab70`

**0/741 differing bytes** on Linux x86-64 node #115 after placing three
ELF RELA fields. The raw object differs in 12 bytes. The [offline log](offline.log)
includes ten behavioral tests and two single-byte rejection controls.

The FDE at `.eh_frame+0xd45a8` (VA `0xd7b480`) covers
`[0x2a8ab70, 0x2a8ae55)`. Its CIE uses `zR` and the FDE augmentation
is empty, so there is no LSDA. The rustc CIE and the entire call-frame
instruction stream match. The range includes the final four bytes after
the return at `0x2a8ae50`, which handle a second tree miss.

## Behavior and evidence

The [Rust reconstruction](src/main.rs) takes a state reference and a
20-byte key. The caller supplies return storage in RDI. RSI points to
the state and RDX points to the input key.

1. At state offset `0xa18`, a capacity word of `0x8000000000000000`
   selects the tree path. The other representation is a sorted deque.
2. The deque calls a search helper at `0x24cd450`, checks the result tag
   and index against the length, and wraps the logical index using the
   head and capacity. Each row occupies `0xd0` bytes. Its value starts
   at `+0x18`.
3. The tree compares 20-byte keys using `memcmp`. Node keys begin at
   `+0x7f0`, the key count is at `+0x8ce` and child pointers start at
   `+0x8d0`. Values have stride `0xb8`. Both representations read the
   next address at value offset `0xa0`.
4. A first miss writes a zero tag and leaves the payload uninitialized.
   A hit triggers one more lookup in the same map. On a second miss,
   return the first address. On a second hit, return the second address.
   Both successes write tag 1 and the 20-byte payload at output offset 1.

Only `resolve` is claimed byte-exact. Names and field meanings are
inferred. The search helper uses Rust's deque binary search and is
outside the comparison. The [tests](src/tests.rs) use [local fixtures](tests/fixtures.rs)
for both representations, including cycles, wrapped rows and a deep tree.

## Offline reproduction

Use Bash, Python 3.10+, GNU utilities, a system linker and plain rustc
1.95.0 for x86_64-unknown-linux-gnu. Set `RUSTC` to override the compiler
path in [check.sh](check.sh). The node is read as data.

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```

Verification rebuilds with `rustc --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`
and compares the complete output with `offline.log`. To regenerate the log
and manifest after a change, run `python3 replay.py record /tmp/neon_758_hl/hl-node`.
Both modes run the same checks before accepting the result.

The [verifier](compare.py) validates the symbol extent, relocation locations,
types, names and addends. It computes each signed displacement as
`S + A - P` with addend −4. No bytes are skipped.

| Field offset | Relocation | Destination |
| --- | --- | --- |
| `+0x5b` | GOTPCREL | `memcmp` slot `0x64dfb50` |
| `+0x117` | PLT32 | deque search `0x24cd450` |
| `+0x263` | PLT32 | deque search `0x24cd450` |

Two independent copies each have one bit flipped, at the call opcode
`+0x116` or the GOT displacement `+0x5b`. Each comparison must reject
exactly the mutated offset.

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc | `94a1adc9a810ad85b67c1b10280f6032c27a13117559173c216909e2d920f12d` |
| Target and placed | `e52ae1c214bfab7f000a6156f14eca08bcc9f26e5021dd5f78e716dce0a6b519` |
