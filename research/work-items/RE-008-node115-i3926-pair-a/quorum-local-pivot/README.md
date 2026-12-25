# RE-008 #3926 · Quorum pivot and recursion across codegen units

Consensus, Linux x86-64 node #115, original ELF VAs.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 222005b74705fb0168d685e548a49d5494a5edfb. MIT replay.
Rust 1.95.0 (59807616e) sysroot under its existing licenses.

## Reproduce

From repository root, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
GNU ar. Offline only. No captured executable runs. Two static archive
builds per configuration from the same joined quorum Rust and allocator
as quorum-grow-link. No added Cargo dependencies.

```sh
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-i3926-pair-a
q=$p/quorum-local-pivot
w=$(bash "$p/quorum-drain-archive/build.sh")
bash "$p/quorum-grow-link/build.sh" "$w"
"$w/tests"
bash "$q/build.sh" "$w"
python3 "$q/check.py" "$w" > "$w/comp"
cmp "$w/comp" "$q/trace.log"
```

## Evidence

Both baseline tests passed. Replay requires all of quorum-drift-cycle's
trace including dynamic bindings, addresses and the 147 quicksort
differences. The eight-unit base passes r8 at the median call. Its
224-byte median saves r8 at +0x47 and reloads it at +0x61 and +0x7f
for the second and third recursive calls. No comparison reads that
value. The guard also differs, with a mask test instead of cmp rcx,8.

Changing only base from eight to four codegen units puts the median
in the quicksort object. Its local calls at +62, +84 and +110 have
no object relocations. The new guard and absence of r8 traffic match
the target. This explains a reproducible codegen difference without
identifying the producer's actual flags. Quicksort now calls the pivot
at +0x109. Its two panic records use the shared string pool at +80.
The path including terminator and both 24-byte records agree with #115.

| ELF VA | helper | raw equal | placed equal | FDE VA / bytes |
|---|---|---:|---:|---|
| 0x4e65cd0 | median3_rec | 195/203 | 203/203 | 0xf2d948 / 72 |
| 0x4e775f0 | quicksort | 1401/1463 | 1463/1463 | 0xf2f698 / 80 |
| 0x4f67a40 | drift | 1719/1763 | 1763/1763 | 0xf38768 / 76 |

All four base objects repeat byte for byte. trace.log preserves bodies,
fields and frame programs. Each relocation uses S+A-P at the listed
symbol or cell, no masks. All three CIE/FDE comparisons pass after
placement, including drift previously four bytes too long. The replay
rejects 3429 one-byte mutations and retains the swapped panic control.

## Limits

The existing foundation comparisons cover these VAs in other contexts.
No registration or gate. This ties recursion to quorum monomorphizations,
without proving the full collector, library implementations, or node.
Next compare the allocating driftsort_main wrapper and cleanup paths.
