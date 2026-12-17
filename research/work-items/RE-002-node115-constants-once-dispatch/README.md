# RE-002 #3909 · Which constants callback does Once invoke?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `f6f8fed12c0159bc641db2326aa7c7d1a3cc7b50`, component constants.
All addresses below are ELF VAs.

The catalogue already records raw equality for all 40 global_constants
FDEs (23,050 bytes). The [placement packet](../RE-015-i3909-cgu-reloc-placements/)
labels two callbacks. Their code cannot distinguish those labels. This
checks the incoming edge from the [scratch-name accessor](../RE-015-node115-scratch-name-pair/)
through the generic Once helper to the selected callback.

## Evidence

[Offline output](offline.log) shows both Rust candidates match **both**
102-byte bodies at 0x1774bf0 and 0x1774c80. Each gives 90 equal bytes before
placing signed disp32 fields at +86, +92, +98 against the prior destinations
0x6411260, 0x64df830, 0x64dffd0 and 102 afterwards. No masks remain.
The independent [Rust probe](dispatch.rs) uses an opaque 80-byte payload
with alignment 8. Its RCX reference identifies the 40-byte table. After
the three header words (0,8,8), compiler R_X86_64_64 records assign
+0x18 to the FnOnce shim and +0x20 to the call_once_force closure.

In 0x1568d80..0x1568dd6 the nonzero guard route passes 0x6411220
in RCX and a pointer to the stack cell pointer in RDX. GOT 0x64df9f0
selects 0x5c87d50. For the initial guard value 3 and ESI=1, successful
cmpxchg at 0x5c87d93 leads to 0x5c87e28. The helper restores saved
RDX and RCX into RDI and RAX. Instruction ff 50 20 at 0x5c87e44
therefore dispatches through 0x6411240 to **0x1774bf0**. The shim
0x1774c80 occupies 0x6411238. The closure follows the two pointers
to 0x64f06c0 and on the unpoisoned path calls [rbx] at 0x1774c10.
The initial RELATIVE addend there is 0x17785f0 (StaticConfig::new).

Only one assignment survives. Swapping slots, redirecting the call to
+0x18, removing the shim and flipping one code bit all fail the relevant
checks. This establishes a static dispatch path and supports the compiler
roles. It adds no coverage or gate credit. Original types, concurrent
execution and ELF identity remain open. Next check the poison route.

## Offline replay

Python 3.12.3, GNU objdump 2.42, rustc 1.95.0 (59807616e).
From the repository root after make index fde-index, both builds and
logs compared equal. The probe is compiled only. No component changed.

```sh
set -e
p=research/work-items/RE-002-node115-constants-once-dispatch
mkdir -p work/3909
for i in a b; do
  rustc +1.95.0 --edition 2021 --crate-type lib -O -C overflow-checks=yes --emit=obj "$p/dispatch.rs" -o work/3909/$i.o
  python3 -B "$p/check.py" work/3909/$i.o > work/3909/$i.log
done
cmp work/3909/a.o work/3909/b.o
cmp work/3909/a.log work/3909/b.log
cmp work/3909/a.log "$p/offline.log"
python3 -B -m unittest tests.test_constants_thinlto_byte_matches_115 -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Three ThinLTO tests and python3 tools/verify_imports.py passed.
At the baseline python3 tools/verify_packets.py stopped on the unrelated
RE-008 manifest mismatch for tools/catchup_initial_state_115.py.
