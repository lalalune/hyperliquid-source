# RE-012 #3921 | Which cache rows reach each collector call?

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 6938cbdc484f334d06bbed3df433235ca1f7629a.
Only this directory changes. Previously the replay supplied an iterator.
Here it poisons that buffer and starts from the closure and cache header.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, GNU objdump
2.42, rustc 1.95.0 (59807616e), use the two locked offline release
builds of src/node115-info-vault-summaries-select from
[the parent replay](../parent-tree-read/README.md). Then run

```bash
set -e
p=research/work-items/RE-012-node115-vault-summaries-cache-read/payload-iterator
bash "$p/run.sh"
for spec in '8a4 8d2 return' '997 b0a alternate'; do
  set -- $spec
  objdump -d -Mintel --start-address=0x2a4a$1 --stop-address=0x2a4a$2 artifacts/node/115/hl-node | sed 's/ <.*//;s/[[:space:]]*$//' | cmp - "$p/$3.txt"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

ELF VAs. See ../disassembly.llvm.txt for the two wrapper xrefs and
payload prologue [0x2a4a560,0x2a4a5a6). The first three captured pointers
reach r14, r12 and stack +8. From a synthetic held read lock the
interpreter steps [0x2a4a67a,0x2a4a6e7) or the zero +0x118 branch
from 0x2a4a997 up to 0x2a4ab05 (alternate.txt). Both load +0x6b8,
add 120 times +0x6c0 and pass these bounds followed by the captured
leader and cutoff pointers to 0x235d840. The call destinations differ
in stack placement (+0x50 and +0xb0). Both stage the result at +0x70
before release. The return copy [0x2a4a8a4,0x2a4a8d1) restores the
24-byte vector to the saved destination and balances the stack.

- Change types: non-ui
- Test results: 108/108 ordered row and capacity comparisons per site
  per build, lengths 0 through 35 with capacity 40. See
  ../collector-boundaries/rust.txt for the exact independent Rust output.
- Proof of change: reversing length to capacity adds 4200 bytes at five
  rows. A stride of 119 subtracts five. Both mutations are rejected at
  each call before the collector reads the altered range.
- Runtime logs: offline.log records exact FDE hashes, case totals, SHA-256
  of newline-joined rows without trailing newline, and the four controls.

Static fragments only. Lock acquisition, timing, unlock and instrumentation
are skipped. Allocation, memcpy and child subtree cloning retain the
collector-boundaries stubs. No byte masks, new windows or gate requested.
Next check that the future passes these captures and forwards this vector.
