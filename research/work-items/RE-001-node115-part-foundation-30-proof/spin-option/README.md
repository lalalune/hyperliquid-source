# RE-001 #3906 Foundation spin budget option

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 58858c70ce1cbd9ef993a1a784513c447f464f67 allowed arbitrary limit
samples. src/node115-billion-remainder/lib.rs now projects the write
after key selection with set_spin_limit. The probe passes the resulting
word into spin_lock for two CPUs and success on attempt four.

## Evidence

offline.log records ELF VAs, FDE headers and hashes, raw instructions,
key bytes and PLT resolution. At 0x634a35d length 14 leads to strncmp
against mutex_max_spin at 0x43242d. Equality selects 0x634aec7. The
caller clears errno and supplies base zero and an end pointer to
[0x63be700,0x63be94e). Nonzero errno or partial consumption selects
0x634aefc. A signed result below -1 branches to 0x634cc27. Otherwise
0x634b7c9 writes the qword at 0x64ffc98 loaded at 0x63bf6c0.

The multiply-add wraps, then compares unsigned against the previous
accumulator. Thus 18446744073709551616 trips errno 34 while
22000000000000000000 is accepted as 3553255926290448384. All ones
maps to the same stored word as -1. The Rust implementation needs only
acceptance and the final word. Early rejection of malformed prefixes
preserves those outputs even when the helper consumes a partial value.

## Reproduce

From root on Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools
0.32 and rustc 1.95.0 edition 2021 -O with locked offline Cargo checks.
Only reconstructed Rust executes. tests.log replaces checkout with PROJECT.

```sh
export PYTHONPATH=work/i39libs
d=research/work-items/RE-001-node115-part-foundation-30-proof
bash "$d/interval-pair/check.sh" spin-option
for i in interval-scan deferred-visit shard-visit timed-lock spin-lock affinity-count; do
  python3 -B "$d/$i/replay.py" | diff "$d/$i/offline.log" -
done
(cd "$d/spin-option" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

3,888/3,888 distinct cases matched across three previous limits and
all byte values in five positions plus edge cases. Five corrupted
instruction variants diverged. Representative rows give input hex
(blank for empty), projected (unsigned result, consumed, errno), then
acceptance, resulting limit, pauses and acquisition. Fixtures end in a
synthetic NUL beyond the supplied length. Static replay specializes
base zero and non-null output, grouping arithmetic and pointer operations.
It excludes diagnostics, token splitting, other bases and scheduling.
No compiled-byte comparison, normalization, two-build result, new
registration or gate. Next trace the option readback at 0x6370d33.
