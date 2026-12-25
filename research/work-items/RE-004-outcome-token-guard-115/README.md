# RE-004 #3908 · Which outcome tokens pass the deployment check?

Assets, Linux x86-64 node #115 only. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8601f56194. Static evidence for one relocation-qualified assets
window. The three direct callees are supporting comparisons only.
No acceptance gate requested.

## Reproduce

Run at the repository root on Linux x86-64 with the pinned dependencies
available offline. [offline.log](offline.log) records stdout, input hashes
and versions (rustc 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33).

```sh
p=research/work-items/RE-004-outcome-token-guard-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x469f810 --stop-address=0x469fa53 "$elf"
objdump -d -Mintel --start-address=0x3c07f5d --stop-address=0x3c07fd5 "$elf"
```

[replay.sh](replay.sh) builds IndexMap 2.7.1 and the jemallocator from
the existing locked risk and RE-004 b19 harnesses. It compiles [guard.rs](guard.rs)
twice at opt-level 3 with checked arithmetic, 16 codegen units and no
explicit cross-crate LTO. The only executable tested here is authored Rust.
The risk module is reused from [the system balance packet](../RE-010-node115-system-full-balance-identity/README.md).
The object reader and comparison follow RE-004-position-ratio-115 and
RE-004-capped-spot-order-115. Initial generation uses
`bash "$p/replay.sh" --generate`, then `python3 -B "$p/census.py"` calls the
repository shard writer. Replay without the flag checks the committed bytes.

## Observations

All coordinates are ELF VAs with exclusive ends. In the caller
0x3c07de0..0x3c087a1, 0x3c07fa4 and 0x3c07fc0 call the same function
with RSI pointing at four pointers, RDX advancing 32 bytes between
calls and RDI pointing at separate output areas. Both calls precede
the first output tag read. The callee occupies 0x469f810..0x469fa53,
FDE 0x12ba4f0. See also the [location edge](../RE-001-node115-loc-edge-469fa26/README.md).

1. The key at input +0 must be in the tree rooted at context[0]+0x1b8.
   A miss writes tag 401 and the 26 bytes at 0x7db3d1 by reference.
2. A hit in the map at context[0]+0 writes tag 401 and the 30 bytes
   at 0x7db3a1. Empty and singleton maps bypass the hash and search
   calls at 0x469f926 and 0x469f936.
3. At 0x469f948 the key and context[1] go to 0x3c0bdb0. False selects
   tag 401 and the 18 bytes at 0x7db3bf. In the matched helper the
   system user's token must have total u64::MAX and zero hold.
4. The token stride is 344. A missing token reaches unwrap_failed
   with spot_meta.rs 119:33. The count at token +96 can be zero.
   A count above one returns tag 257 before indexing. For one,
   the index from the vector at +80 must be in bounds, else the
   panic references spot_meta.rs 590:25. The second word of the
   32-byte pair must equal *context[3], else the same tag 257.
5. Success at 0x469f9a6 transfers the three input words from +8
   to output +8, puts the key at +32 and writes tag 418. On error,
   nonzero capacity leads to a tail jump through 0x64df4a0. Unwind
   cleanup at 0x469fa35 releases the buffer then resumes unwinding.

## Implementation and comparison

| Role | Start | Raw equal | Outside RELA | Placed |
| --- | --- | ---: | ---: | ---: |
| Deployment check | 0x469f810 | 528/579 | 527/527 | 579/579 |
| IndexMap hash | 0x47172c0 | 367/371 | 367/367 | 371/371 |
| Core search | 0x3ed2180 | 212/244 | 212/212 | 244/244 |
| Balance predicate | 0x3c0bdb0 | 359/393 | 357/357 | 393/393 |

The first model with an explicit success variant and an outlined map
lookup produced 443 bytes. The Result niche, a second key width,
and a cold pair failure recover the block layout. Reading the quote
as an ordinary word before the comparison still differed at +0x190
in one 579-byte build (opposite CMP operands). Checking the index first
and using a relaxed load reproduce the ordering. This models the observed
load. The caller builds a stack value and the machine instruction alone
does not establish atomic source storage. String versus another owned
byte buffer, the unused error payload, Rust type names and original
source structure are also inferred.

[census.json](census.json) records both sides, fields, FDEs and raw
differences. Only four bytes per actual PC32, PLT32 or GOTPCREL
relocation are excluded from the unplaced comparison. Each field is
decoded and placed as S + A - P. The two +76 addends in the balance
helper select the state at default +80. The guard's three direct
relocation symbols select their own object bodies. Its CFI agrees
apart from four trailing object DW_CFA_nop bytes. CIE personality
displacement is link-specific. The 16 LSDA bytes at 0x346b7c agree.
The helper CIEs and CFI match without padding and have no LSDA.

## Results and limitations

Only this guard qualifies among 96 equal-length text FDEs. The search
also qualifies under masks at 0x26f5c10 and 0x3ed2810. The direct call
distinguishes 0x3ed2180. No helper or twin registration. [verify.py](verify.py)
rejects 1,587 individual byte mutations and 31 single-destination shifts.
[controls.rs](controls.rs) covers layout, precedence, tree and map paths,
the balance boundary, pair count, quote mismatch, two panic paths and
ordered output. No explicit vtable dispatch appears in the guard.
Diagnostic source locations differ in the rebuild. Transitive helper
targets, runtime allocator and unwinder, lazy state, personality binding,
linked data and whole-component ownership remain open. Next compare the
caller at 0x3c07de0, especially the error precedence after both checks.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` in 0x469f810; the harness had that code in `guard.rs`.
It is now `Meta::pair and Meta::token` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
The token lookup unwrap that #115 reports at l1/src/spot_meta.rs:119:33 moved there too (Meta::token). replay.sh also remaps the local rust-src to /rustc/COMMIT. bodies.bin and census.json are unchanged.
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
