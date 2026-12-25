# RE-007 #3920 · HIP-3 reserve deployment gate

One first-party `dex-registry` function at [0x45294a0, 0x45295a4)
matches **224/224 comparable bytes** and all 260 bytes after observed
placement. All addresses are ELF VAs in Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The 131,279 registered windows across all owners at
`9728374280b7051d25c9b045f9c806268a5b8a74` had no overlap. Rechecked
at `6809e8dd17ab1d30fe1e281a802d21f17c193950` (131,308 windows).
No gate request.

## Reproduce

From the repository root use Python 3.12.3, pyelftools 0.33 and Capstone
5.0.7. The first replay only checks saved evidence and the pinned node.

```sh
set -eu
p=research/work-items/RE-007-i3920-reserve-gate
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

For the linked comparison and behavioral checks, use Linux x86-64,
rustc 1.95.0 (59807616e, LLVM 22.1.2), Cargo 1.95.0, GCC 13.3.0 and
GNU ar 2.42. [build.py](build.py) copies the probe, resolves the
vendored paths and builds the negative control then the candidate.
Each uses one job, an empty Cargo home, offline locked resolution,
ThinLTO, opt-level 3, overflow checks, 16 codegen units, v0 names,
saved objects and an LLD map.

```sh
set -eu
p=research/work-items/RE-007-i3920-reserve-gate
mkdir -p work
d=$(mktemp -d work/reserve.XXXXXX)
for r in first repeat; do
    python3 -B "$p/build.py" "$d/$r"
    python3 -B "$p/replay.py" --build "$d/$r" > "$d/$r.log"
    cmp "$p/offline.log" "$d/$r.log"
done
```

Three fresh pairs on Boat agreed on the [log](offline.log),
[unplaced compiler section](bodies.bin) and [report](census.json).
Use `--write DIR` with `--build` to export fresh evidence. Only the two
independent Rust executables run. The captured node is read statically.

## Evidence

[gate.rs](gate.rs) implements the same check as
[registry.rs](../../../src/dex-registry/src/registry.rs) over a
0x510-byte row projection and the existing MIT
[L1Err layout](../../../src/dex-registry/identity/clearinghouses_names/ext/src/lib.rs).
The only interpreted row words are the record count at +0x10, the
Main niche at +0x378 and the reserve count at +0x448. The result uses
112 bytes, aligned to 16. Unused error variants remain opaque here.

The comparison at 0x45294a6 takes the Main refusal path only when
subtracting the metadata word from zero overflows signed i64. On the
other path two unsigned subtractions saturate at zero. Division by
five uses the high product with 0xcccccccccccccccd shifted right two.
Accept only if `used < 7 + records.saturating_sub(used).saturating_sub(3) / 5`.
Success writes u16 0x1a2. Each refusal writes 0xf0 and an owned String
with capacity, pointer and length at +8, +16 and +24. The messages are
46 bytes at 0x7d3c12 and 32 bytes at 0x458640. No row writes occur.

Three [registration callers](../RE-007-node115-nested-dex-registry-007-proof/)
use the same RELATIVE slot 0x64e7c50. Each compares the tag at
rsp+0x30 with 0x1a2 and copies seven aligned 16-byte lanes to rsp+0xc0
on failure. The storage size does not establish that every byte is live.

| Caller FDE | Call | Failure copy |
| --- | --- | --- |
| 0x2c46270 | 0x2c463c6 | 0x2c46a9d |
| 0x55aa140 | 0x55aa2a4 | 0x55aa994 |
| 0x55ab210 | 0x55ab374 | 0x55aba64 |

[oracle.rs](oracle.rs) replays all 1,482 reserve records from the
[prior #115 handler oracle](../RE-007-i3920-register-asset-handler/oracle.tsv).
Both builds agree on 765 accepted, six Main and 711 exhausted cases,
including exact messages. Extra scalar checks exercise the niche
neighbors and the 14/15-record boundary at seven used. These synthetic
words make no full-row validity claim.

## Comparison and limits

There are 224/260 raw matches. The only masks are four compiler
GOTPCREL fields and five PC32 fields. The +26 and +12 addends reach
the last and middle 16-byte reads in the 46-byte message. Every
displacement equals base plus addend minus field VA. Placing the
nine recorded fields gives SHA-256
`8a911129ebc827c5acfad23b7fc5269ffcb64eb0e2d75e70c66012eff208842b`.
The [replay](replay.py) compares the complete STT_FUNC, FDE 0xeccd50,
CIE 0xca6ed8 and CFI, allowing four terminal zero alignment bytes in
the object FDE. There is no LSDA. The report removes anonymous label
hashes after symbol resolution.

Both allocations use slot 0x64df480 to reach 0x6355830. Null results
call 0x141e264 via 0x64df498 with alignment one. The same link checks
the four complete helpers in the log, the two raw_vec branches,
capacity-overflow message and panic location. The native member uses
the [jemalloc placements](../RE-002-node115-jemalloc-source-link/)
with validated GOT and TLS relaxations. No helper coverage is claimed.

A preliminary two-tag projection produced 238 bytes
(`380d6549a331aa3ecc27cb148d8faca58abd0cb7469e9a76c24e585f2e84fd83`).
Using the established error envelope restored the length. Binding the
counter after the Main check leaves eight fixed differences in load
order. The candidate binds it earlier on the initialized test row.
The optimizer still loads it only on the HIP-3 path. The replay rejects
every omitted mask and detects each redirected field, edited literals,
changed fixed bytes and a changed incoming call.

The original compiler configuration, full error type, transitive
allocator behavior and whole caller implementations remain open.
Next compare the three enclosing registration dispatch paths.
