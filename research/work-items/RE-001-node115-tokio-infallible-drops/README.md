# RE-001 #3929 · Tokio task cleanup with an uninhabited output

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 38d9142afe. Foundation allocation. Which stage layout accounts
for the two cell releases and their shared landing path? Static
comparison with layout representatives. No gate change.

## Reproduce

Linux AMD64, Python 3, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0
and LLVM 22.1.2. From the repository root with locked dependencies
cached, run

```sh
p=research/work-items/RE-001-node115-tokio-infallible-drops
python3 -B "$p/census.py" > work/task-stage.log
diff -u "$p/offline.log" work/task-stage.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The checker uses offline Cargo builds of tokio 1.53.1 from
`RE-011-i3922-permit-wait/harness` and
tikv-jemallocator 0.6.0 from `RE-010-node115-l1-shared-hash-byte-matches/harness`.
Use cargo +1.95.0 fetch --locked in each harness if the cache is empty.
The independent Rust probe takes the spawn path for a 232-byte future.
Two ThinLTO builds with 16 units agree on all retained probe objects.
The linker is a no-op. No probe or node execution. Initial registration
uses the same checker with --generate --register followed by make catalogue.

## Observations

All addresses are ELF VAs. S3 rows 636, 673, 677 and 747 have empty attribution.
The 372-byte bodies are called from paired shutdown paths at 0x1488bfd
and 0x1489edd. Each also has three other direct callers. See census.json
for the .text call and jump scan with instruction boundaries. Both use
+32 for a reference count pointer, +48 for a discriminant, +56 for the
future, +288 for the trailer and +320 for the optional hook pointer.
Normal and unwind releases pass size 384 and flag 7 to the deallocator.

The only different destination between the two releases is the scheduler
Arc drop. Slot 0x64dfdb8 relocates to 0x5ce86d0 and 0x64dfdc8 to
0x5ce8da0. The [handle selector](../RE-001-async-duration-step-2f760-115/)
takes these in tag order 0 then nonzero. A separate 43-byte
runtime Handle drop matches 0x1471ba0, including both references.
The checker requires its two Arc symbols to equal those of the two
dealloc specializations in the corresponding order. Its zero tag
selects current-thread, the other selects multi-thread.
The hook slot 0x64dfdc0 relocates to 0x5ce8580.

At 0x146e322 and 0x146e872 cleanup calls 0x146b9f0 with the stage
address. The third caller at 0x1474f8b passes a stack slot. Stage tag
zero tail-jumps to 0x1472e30 with the payload at +8. Tag one tests +16
for a non-null pointer and uses the vtable at +24 to drop and deallocate
a boxed payload. Other tags skip both. The only other direct references
to 0x1472e30 are 0x146e23f and 0x146e78f.

## Future cleanup

The byte at +72 selects the cleanup in 0x1472e30. State 0 uses the
captured receiver at +40. State 3 uses the suspended receiver at +80.
Both OR the closed bit 4 into the word at +48 of the shared allocation
using lock cmpxchg. The mask 10 compared with 8 guards a wake via
vtable +16. The mask 3 compared with 1 guards clearing bit 0 and
dropping the other waker via +24. Bit 1 guards removal of the value
at +56. Both paths release the Arc via 0x64dfe48 → 0x15c2d00.
State 4 checks nested suspension tags at +224 and +216, the scheduler
handle at +104, and calls the Option<Timer> drop at 0x1472b90 on
the field at +120. The result allocation starts at +48. The final
release uses capacity and pointer at +0 and +8.

These paths support Tokio oneshot and nested sleep as a layout model.
The probe captures a String, Duration and Receiver<String>. It holds
the result across two nested async calls into Tokio sleep. The string
and duration types and the divergent terminal path are representatives.
The source does not establish the original computation. carrier.rs
owns channel construction and sender disposal so the receiver refers
to external Arc cleanup. With the channel local to the probe the
future destructor measured 704 bytes, with direct calls at the shared
release sites. The split build gives 707 and the matching GOT fields.
The checker also verifies that the Stage and dealloc relocations name
the same async destructor specialization, ignoring LLVM clone suffixes.

## Comparison and limits

| Function | FDE, end exclusive | Raw | Outside RELA | LSDA |
| --- | --- | --- | --- | --- |
| core async drop | 0x1472e30..0x14730f3 | 635/707 | 635/635 | 76 |
| core Stage drop | 0x146b9f0..0x146ba92 | 148/162 | 146/146 | 12 |
| Tokio raw::dealloc, current-thread candidate | 0x146e210..0x146e384 | 320/372 | 316/316 | 64 |
| Tokio raw::dealloc, multi-thread candidate | 0x146e760..0x146e8d4 | 320/372 | 316/316 | 64 |

Each has one match with the listed destinations. The two dealloc
specializations have distinct symbols, sections and scheduler relocations.
Their unplaced instruction bytes are identical. The three code shapes
total 1,241 bytes across 1,613 target bytes. Each field is a four-byte
PLT32 or GOTPCREL with addend −4. bodies.bin holds the source sections
and supporting drops for Trailer at 0x1471d30, Handle at 0x1471ba0
and the shared oneshot allocation at 0x15c2d00. The latter matches
156/176 raw and 156/156 outside five fields. The four receiver cleanup
references must name that exact carrier symbol. No supporting drops
receive credit. census.json records the symbols, offsets, raw
differences, input hashes and unwind records. CFI excludes placement,
CIE references and trailing zero padding. LSDA bytes compare directly.
Corruption checks cover each non-field byte, each destination, truncation,
CFI and LSDA.

Infallible is a representative output. Unit output gives an extra guard
and lengths 169, 379 and 379 for Stage and the two deallocations.
The async drop remains 707 bytes. The compiled dealloc landing pads
call CoreStage glue. That 162-byte helper differs at 89 unmasked bytes
from 0x146b9f0, including reversed branch order. The separate Stage
specialization matches. Both negative comparisons are retained. Thus
the four window matches leave linked call closure open. The candidate
Option<Timer> drop is also longer than 0x1472b90, 207 versus 136 bytes.
The other two masked matches for the async job (0x15df5d0, 0x15f5e00)
refer to different Timer functions and receive no credit. Scheduler
internals, waker and payload dispatch, panic and allocator bodies,
exact application types and whole ELF remain unresolved. Next check
the three poll-state transitions against their caller and the oneshot
payload construction.
