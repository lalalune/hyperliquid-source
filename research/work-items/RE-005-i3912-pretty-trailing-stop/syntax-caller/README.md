# RE-005 #3912 · trailingStop syntax failure with a shared lookup

Action-wire on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference 60ec7a248f7f44130c846f712942d8bd621179e3.
Does retaining std::env::var_os::<String> in the linked writer eliminate
the argument-register difference in ../syntax-style?

## Reproduce

From the repository root with fresh directories and the offline locked
dependencies available. Linux x86-64, rustc 1.95.0 (59807616e), cargo
1.95.0, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Use an empty
Cargo target directory to avoid globbing multiple versions of serde_core.
The sole driver change takes a function pointer. No ELF or lookup runs.

```bash
set -eo pipefail
p=research/work-items/RE-005-i3912-pretty-trailing-stop
d=$p/syntax-caller
export CARGO_TARGET_DIR=$PWD/work/dec3912deps PYTHONPATH=work/esc-libs
for n in C D; do
    bash "$p/build.sh" work/dec3912$n
    bash "$d/build.sh" work/dec3912$n paired
done
python3 -B "$p/syntax-style/compare.py" work/dec3912C work/dec3912D | tail -1
bash "$d/replay.sh" work/dec3912C work/dec3912D | diff -u "$d/offline.log" -
```

## Evidence

ELF VAs. replay.sh applies the existing syntax-failures and syntax-hook
checks to both new links via temporary directories under work/. It keeps
the full intermediate traces there and emits writer sites, hook bodies
and totals in offline.log. Linked hook literal displacements can vary as
recorded in ../syntax-hook. The #115 writer call at 0x46d4847 still binds
0x5c54800. Its allocation failure path conditionally selects 0x5c9ad9a
via 0x5c81140. At 0x5c9ae2b the indirect call reaches the selector
[0x5c9af30,0x5c9b02c). The additional compiled var_os caller at +136
and the linked selector at +96 now call the same lookup. No assumption
about the original source caller set is required.

## Implementation and comparison

Before, the ordinary writer passed the key in rsi (selector +91 byte b5).
After, the paired driver passes it in rdx (95), matching #115. The
callee now has the target extent of 303 and saves rdx at +11.
The selector object and linked body repeat across both builds. The log
includes object relocations and complete FDE-bounded code. Two PC32
fields (+19 and +200) bind one BSS byte, PLT32 fields (+97 and +119)
bind 0x5c81950 and 0x5c74b90, and GOTPCREL +189 resolves through
0x64df4a0 to 0x635de30. All addends are -4. Placement uses verified
destinations. CIE and FDE agree excluding CIE distance and initial PC.

## Results and limitations

One selector advances from 236/252 raw and 251/252 placed to 237/252 raw
and 252/252 placed. Flipping bit zero at each of 252 object offsets
fails replay, including the five zero displacement fields. This is
evidence for the existing node115-thinlto-5c9af30 dependency association.
No new registry range or gate. Original compiler choices, full lookup
comparison, and the 2670 versus 2667 byte writer remain open. Next check
the lookup's lock references and cleanup landing pads.
