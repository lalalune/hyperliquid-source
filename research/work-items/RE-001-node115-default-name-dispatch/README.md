# RE-001 #3906 · Which name comparisons are reached at 0x60bf5f0?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `ca525dd2bdd1548890075e17cafe9bb93f36adc2`. Review of #11369
(`a628b88960aa39a5961dfa5b44d213cc804f36f7`), following #11348.
Scope is the default name and matcher decisions in Foundation utilities.
The [initial packet](../RE-001-default-name-115/README.md) supplies the
initializer, global literal, xrefs and the prior interpretations.

## Blocker and observation

The submitted model passed 108 checks yet returned false for kind 2 with
a successful match of `custom` against itself. It returned true for the
same strings with kind 4. [before.txt](before.txt) preserves both results.
Neither the prior model nor the submission could represent the kind-2
miss edge. The original packet verifier expects the literal summary
`all 92 tests passed`. The extra cases run separately to preserve that
packet and retain the submission's valid presence checks.

[static.txt](static.txt) records virtual addresses, FDE extents and hashes,
instruction bytes and five inverted-branch controls. These two callers at
0x6086bf9 and 0x60a74a9 both pass a record at node +0x28. The wrapper
initializes the return register to false. Unsigned subtraction at 0x60bf62e
and the branch at 0x60bf639 admit dword kinds 1 through 3. The status test
reads one byte. For stable descriptor kinds the successful paths are

| Kind | First comparison | On a miss |
| --- | --- | --- |
| 1 | Matcher output | False |
| 2 | Global via 0x5e4bcf0 | 0x60bf724 goes to 0x60bf6bb for output comparison |
| 3 | Global inlined | Length miss goes to 0x60bf6bf, equal-length byte miss can rejoin at 0x60bf6db |

A length mismatch or two empty strings skips the byte read. A reached
positive-length compare requires readable buffers. Invalid buffers are
model errors. Null tests at the two holders, lookup results, fifth argument,
base entries and resolver delegate remain local to their native branches.
The three flag tests dispatch to a common load. Short strings use the map
length gate before comparison on the linear path up to 20 entries.

## Reproduce

From the repository root, Linux x86-64, Python 3.14.10, Capstone 5.0.7,
rustc 1.95.0 (59807616e, LLVM 22.1.2). Only locally built probes run.
The target is read as data.

```bash
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
W48=research/work-items/RE-001-node115-default-name-dispatch
P69=work/default-name-dispatch
mkdir -p "$P69"
python3 "$W48/verify.py" >"$P69/static.txt"
cmp "$W48/static.txt" "$P69/static.txt"
set -eu
for opt in 0 3;do
 rustc +1.95.0 --edition=2024 -Coverflow-checks=yes -Copt-level="$opt" "$W48/matcher.rs" -o "$P69/compare-$opt"
 "$P69/compare-$opt" >"$P69/rust-$opt.txt"
done
python3 - <<'PY' >"$P69/model.txt"
from tools.default_name_115 import matcher_wrapper_decision
names=[(s,len(s)) for s in (b"",b"nullptr",b"nullper",b"custom",b"nul\0ptr",b"nullptrx")]
for k in (0,1,2,3,4,2**32-1):
    for code in (0,1,255):
        for name in names:
            print(''.join(str(int(matcher_wrapper_decision(code,k,name,out))) for out in names))
PY
cmp "$P69/rust-0.txt" "$P69/model.txt"
cmp "$P69/rust-3.txt" "$P69/model.txt"
sha256sum "$P69"/{rust-0,rust-3,model}.txt
cmp "$W48/verdicts.txt" "$P69/model.txt"
python3 tests/test_default_name_115.py
python3 tests/test_default_name_dispatch_115.py
python3 research/work-items/RE-001-default-name-115/verify.py
```

## Comparison and limits

[verdicts.txt](verdicts.txt) gives the full output in loop order with
one column per possible matcher name. Both Rust builds and the Python
model agree on 648/648 verdicts without masking. [offline.txt](offline.txt)
includes the original gate replay and separate regression cases.
The independent Rust path has no dependencies. It compares decisions,
with no claim of object-code equality, a recovered manifest or a new
acceptance gate. The status and output are injected. Descriptor mutation,
faults, allocation, exception cleanup and the implementation of the matcher
are excluded. Next question — which kinds at 0x60bb9a0 supply an empty
output on success?
