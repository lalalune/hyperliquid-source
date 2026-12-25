# RE-001 #3929 · Where does the unnamed launch drop its join interest?

Foundation to node-runtime. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2bc47d4000349c5136601889f7500ac640344f6e.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
GNU readelf 2.42 and rustc 1.95.0. From repository root:

```sh
d=research/work-items/RE-001-node115-entry-start/join-fallback-15e3180
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >/tmp/join-check.log && diff -u "$d/offline.txt" /tmp/join-check.log
```

Static ELF only. Rechecks the [producer](../spawn-release-15e6260/README.md)
including both unwind paths. offline.txt adds five complete catalogue
and readelf FDEs, VA disassembly, relative relocation and two LSDAs.
Only synthetic Rust tests execute. No new dependencies.

## Observed linkage

The [optional-name dispatcher](../../RE-001-node115-foundation-scheduled/README.md)
takes the null branch at 0x15d6f04 and calls 0x15ca9e0. The catalogue
label on 0x15e6260 compresses this relationship. Its direct call here is
0x15cab11. The TLS word equal to 2 takes a separate branch and low word
1 selects 0x1600f50. Only the remaining current-thread path establishes
the table at 0x64025a0. On return 0x15e6303 restores the cell to RAX,
which survives the TLS decrement and epilogue.

The caller at 0x15d6f37 and exceptional paths at 0x15e632b and 0x15e6351
compare 0xcc and install 0x84 on success. Failure tail-jumps or calls
through header+16 then table+32. RELATIVE 0x64025c0 selects 0x15e3180,
jumping to 0x1478530. There bit 3 is mandatory. A retry reloads the
observed word from RAX. With bit 1 set the successful CAS clears bit
3 and calls 0x15ffcb0 with stage 2. Otherwise the mask clears bits
1, 3 and 4. Result bit 4 gates the waker cleanup. These role names
are inferred from the registered Tokio witnesses.

Last reference at 0x14785e5 jumps directly to 0x146fa10, distinct from
table+16's 0x15e4ea0. Both 209-byte bodies have eight corresponding
exception rows and 57 instructions. Comparing mnemonic and operands
with local branches relative to entry and RIP slots resolved gives
three differences. Calls +31/+115 select 0x146dd90 vs 0x15dc090.
Call +171 selects 0x1471d30 vs 0x15ded90. This is target-to-target
analysis only. The payload helpers even have different FDE lengths
(180 vs 169). Full destructor equivalence remains open.

## Independent implementation and limits

join.rs uses sysroot core. Two rustc --edition=2021 --crate-type=lib
-O --emit=obj join.rs builds agree. The complete fallback thunk matches
1/5 raw and 5/5 with PLT32 +1 to the observed harness. No masks.
The caller CAS prefix matches 15/15 raw. Its epilogue differs from
standalone detach. Wrong destination and four byte flips fail.
rustc --edition=2021 --test exercises 160 interested words and missing
interest. AcqRel/Acquire is a model choice. The after boundary records
decisions in tests. Stage, waker, reference release, concurrency and
full harness compilation remain outside the model.

Shared checks earlier in this assignment failed on an unrelated
evm-rpc digest and catalogue evidence pin. No shared files changed.
Recommend an indirect caller annotation for existing windows only,
no duplicate credit or gate. Next compare payload unwind cleanup at
0x146dd90 with the two out-of-line frees reached from 0x15dc090.
