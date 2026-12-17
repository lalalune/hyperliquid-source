# RE-001 #3906 · Foundation 25 · short record packing

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `fb902e17b6a05d0b0f6a9669987d044804705360`.
The packet commit identifies the tested changes. Independently authored MIT Rust.
All addresses below are hexadecimal ELF virtual addresses.

What is the array layout on the short path from 23fe754 to 23fe861?
The single no_std lib.rs in src/node115-stable-record-insertion had a
typed Record, InvalidPrefix and sort_suffix with four passing tests and no
packing operation. Cargo.toml and lock have no external dependencies.
The existing node115-coll-w12-26cf370 window already matches 191/191
bytes against a sysroot specialization. No new identity credit for that leaf.
The new pack_small shares the insertion loop, uses initialized bytes and
models the caller's in-place projection. Only tests and the probe use std.

## Observations

offline.txt contains FDE-derived extents, raw hashes and selected bytes
with Capstone disassembly. The checker decodes from each entry through its
exact end and checks direct local jump boundaries. The caller FDE at
11086a4 covers [23fdb60,23fea14). Its only direct call to 26cf370
is 23fe91f. The earlier RE-001-node115-record-insertion packet describes
the leaf. This replay checks its unsigned JAE skip and JB continuation.

* At 23fde6b the base comes from [rsp+30h]. RCX = 5*RBX with scale 8.
  Stores at byte offsets 0, 8, 16, 32 have widths 8, 8, 16, 4 respectively.
  R15 supplies the key. The increment goes to [rsp+38h]. No store here
  establishes the last four bytes of the 40-byte row.
* At 23fe754 RDI and RBX reload base and count. Below two the branch
  falls through to 23fe775. Otherwise 23fe905 sends counts >=21 to
  23fe993. The indirect call at 23fe99e uses slot 64e5b30 with
  R_X86_64_RELATIVE addend 4f38640. Both calls return via 23fe924
  which reloads the count and jumps to 23fe775. For 2 through 20 the
  direct call gets RSI=count and EDX=1.
* Zero skips packing. For short n >=4, masking RBX at 23fe7ac yields
  n rounded down to a multiple of four. RSI starts at base+8, RDI at
  base+96 (decimal). The loop at 23fe7c0 processes four rows, advancing
  source by 160 and destination by 128. ECX retains n mod 4. At 23fe81e
  RAX initially counts completed rows m (zero for n<4). The tail builds
  destination base+32*m, source base+40*m+8 and limit 40*(n mod 4).
  The two 16-byte loads precede both stores for each row in both loops.

## Inference and limits

Assuming valid writable storage and normal returns, stable unsigned ordering
from prefix one precedes packing for 2..=20. For every sorted index i the
two transfer pairs map [40*i+8,40*i+40) to [32*i,32*i+32). Both halves
are saved before overlapping writes, and the end of each destination is
at or before the next row. Thus forward copy_within preserves all unread
payloads. A singleton still loses its key. Bytes past 32*n stay as after
sorting. The final four payload bytes could be padding. Tests supply
initialized data and assign no meaning to them.

None without mutation at 21+ is a host boundary marker. The actual caller
takes the other helper. Next resolve 4f38640 and allocation handling after
23fe861. No original type, whole caller, indirect xref census, compiler
identity, whole ELF comparison, normalization, registry or gate change.
The caller is a behavioral candidate only. No new byte window requested.

## Replay and results

Run from the repository root on Linux AMD64. Python, Capstone, pyelftools
and rustc versions are in offline.txt. The verifier invokes rustc +1.95.0
--edition=2024 -O for the crate and check.rs under work/. It runs only
the new host probe. The static oracle combines stable unsigned sorting
with actual vector displacement pairs in store order. It rejects a changed
second-row load displacement below the digest check. The 336 short cases
and 16 host boundary cases compare returned lengths/status and all storage,
148192 bytes total. This is a model comparison without captured execution.

```sh
p=research/work-items/RE-001-node115-part-foundation-25-proof
c=src/node115-stable-record-insertion
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$c/Cargo.toml"
rustfmt +1.95.0 --edition 2024 --check "$c/src/lib.rs" "$p/check.rs"
python3 "$p/verify.py" >work/f25-replay
cmp "$p/offline.txt" work/f25-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

tests.txt retains Cargo test stdout (five passed). The integration reviewer
handles the full suite and catalogue.
