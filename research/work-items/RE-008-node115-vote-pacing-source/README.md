# RE-008: source of the #115 vote pacing byte `state+0xbd4`

- Component ID: `consensus` (acceptance issue #3926), task RE-008.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `9d1b5c9ae6`.
- Claim status: observations (instruction text, relocations, the search fragment interpreted
  over constructed trees). Inference: the tree is a Rust `BTreeSet<[u8; 20]>` (or a map with
  zero-sized values): keys of 20 bytes from node `+0x8`, `len` as u16 at `+0xe6`, edges from
  `+0xe8`, and the standard search order. What the set means is not established.
- Scope: the data flow of byte `+0xbd4` inside the constructor `0x2e1b6b0` (FDE
  `0x2e1b6b0..0x2e1da0e`, 9,054 B). The constructor's callers and the producers of its
  argument are not traced.

## Reproduce

Python 3.12.3, Capstone 5.0.7, `tools/x86_115.py` (unchanged).

```sh
p=research/work-items/RE-008-node115-vote-pacing-source
python3 $p/verify.py            # re-derives facts.tsv, search.tsv, controls.tsv
(cd $p && sha256sum -c MANIFEST.sha256)
```

The binary is only read. `verify.py` sweeps the exact FDE with Capstone (the sweep must end
at `0x2e1da0e`), compares 30 anchor instructions, names the import slots from `.rela.dyn` and
`.dynsym`, and runs the search fragment with the shared machine. Entry registers are poisoned.
`memcmp` is stubbed with its C semantics, and the run stops at `0x2e1ba64`.

## Evidence

1. `rbx` holds the second argument (`0x2e1b6d0`). `memcpy(rsp+0xa18, arg+0x110, 0xb8)`
   (`0x2e1b6db..0x2e1b6f6`) and `memcpy(rsp+0x1a40, arg+0x40, 0x90)` (`0x2e1b6f9..0x2e1b70a`;
   slot `0x64df508`, `GLOB_DAT memcpy`) place `arg+0x1b0` at `rsp+0xab8` and `arg+0xb0`/`+0xb8`
   at `rsp+0x1ab0`/`+0x1ab8`.
2. The 20 bytes `arg+0x1b0..+0x1c4` go to `rsp+0xf0`/`+0x100` (`0x2e1b91c..0x2e1b933`), then
   to the search key at `rsp+0xd20` (`0x2e1b96f..0x2e1b985`). The same 20 bytes become state
   `+0xbc0..+0xbd4`, the self address (`0x2e1ccea..0x2e1cd00`).
3. Search `0x2e1b98d..0x2e1ba64`. The root is `arg+0xb0`; null goes to `0x2e1ba62` with
   `ebx = 0`. The height is `arg+0xb8`. Each node's keys are compared in order by `memcmp`
   (slot `0x64dfb50`, `GLOB_DAT memcmp`; length `0x14` at `0x2e1b9f9`). Greater moves to the
   next key. Equal sets `bl = 1` (`0x2e1ba51`). Less, or the end of the keys, takes the edge
   at `+0xe8 + 8*i`, or at height 0 clears `ebx` (`0x2e1bdaf`).
4. `ebx` goes to `[rsp+0x54]` (`0x2e1bb76`, the only store in the FDE), then to `ebp`
   (`0x2e1cb32`, `0x2e1cb53`, the only loads). None of the 126 instructions between
   `0x2e1cb53` and `0x2e1cf14` writes `rbp` or a part of it (8 calls; `rbp` is
   callee-saved). `bpl` is stored to `[rsp+0x18f4]` (`0x2e1cf14`), byte `0xbd4` of the state
   image at `rsp+0xd20` that `0x2e1cf58..0x2e1cf68` copies out (`memcpy`, `0xbd8` bytes).
5. `search.tsv`: 14 vectors over an empty tree, a leaf `[0x10.., self, 0x50..]`, and a root
   `[0x40..]` over leaves `[0x10.., self]` and `[0x50.., 0x60..]`. The byte is 1 for the 6
   member keys and 0 for the 8 others, including a key that differs from self only in its
   last byte. `controls.tsv`: a hit storing 0 (K1), a 19-byte compare (K2) and `je` to `jne`
   after the Greater test (K3) change 6, 2 and 11 vectors.

## Implementation and comparison

The doc comment of `RoundState::vote_pacing_enabled` (`round_progression.rs`) records this
source. Behaviour is unchanged: the model takes the byte as an input, and
`RE-008-node115-vote-time-emulation` replays how `0x2e07a00` uses it.

## Results and limitations

- 30/30 anchors, 2/2 import names, 14/14 search vectors and 3/3 controls hold.
- The `rbp` check covers the linear address range, not a control-flow graph. The fragment is
  interpreted alone: registers are poisoned at entry and only the stack slots and nodes it
  reads are set. The purpose of the set at `arg+0xb0` is not established. No byte-window
  registration or progress gate is claimed.

Next question: what do the constructor's callers (`0x2af2d55` in `0x2af0660`, `0x2cbe3e5` in
`0x2cbbbe0`) pass at argument `+0xb0` and `+0x1b0`?
