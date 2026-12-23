# RE-010 #3919 funding auxiliary keys at the long sort boundary

Exchange, Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Source and reference base 2fbe341173b161355d9992ac3e058aefd1ae8ff1.

## Reproduce

From root, with locked packages cached (initial offline build lacked cc
1.13.0, resolved by cargo fetch --locked --manifest-path on the harness).

    p=research/work-items/RE-010-node115-exchange-funding/long-key-sort
    bash "$p/build.sh" work/i3919-sort/build
    bash "$p/run.sh" work/i3919-sort/build >work/sort-result
    cmp "$p/offline.log" work/sort-result
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: auxiliary-set stopped at 20 retained references.
At linked ELF VAs 0x54b79fb and 0x2be0c2b the collectors branch on
unsigned length >=21 at 0x5346e8f and 0x22c086f. Both pass pointer,
length and stack context through 0x64e4e30 to 0x4f3a3e0. Its direct
call at 0x4f3a488 selects [0x4f619f0,0x4f6206f). The reference-key
BTreeMap collect instantiation in the existing RE-002 residual census
rsc5_nearfix_rv2 ThinLTO harness reproduces this full drift sort.
Type identity remains inferred. No captured code runs.

Runtime logs: offline.log retains tool versions, input hashes, caller
bytes, actual rustc relocation names, full original, target and placed
bodies. Both object sections must match census digests. The four open
GOTPCREL fields name the same compiled quicksort symbol. Use its
registered FDE placement 0x4ec44f0 and unique RELATIVE slot in .got,
independent of the four caller displacements. Resolve memcpy by dynamic
symbol. All six fields use slot minus four minus field VA. No masks.

Test results: one complete function, 1639/1663 raw bytes, 1647 after
prior memcpy bindings (prior hash required), 1663 after placement.
Each neighboring slot and both boundary byte flips rejected.
make catalogue-check on the unchanged registry failed in
tools/byte_progress.py:189 with Overlapping/out-of-bounds relocation field.

## Results and limitations

Controller candidate replaces node115-rsc-4f619f0 in place as rust-core
with the linked hex row and no remaining fields. No new first-party
coverage or gate. No allocator, dynamic libc, unwind or whole-path
equivalence. Next verify the recursive quicksort and panic data.
