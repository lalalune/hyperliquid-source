# RE-001 #3906 Foundation | TZif footer dispatch

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 98d35c0e26a9acdd4ddd1bd4da481158df6731cf accepted bare POSIX rules only.
The independent src/node115-base/src/posix_recurrence.rs now consumes a whole
wide-block suffix. No manifest, dependency or lockfile changes.

## Reproduce

From root with work/ available

    python3 -B research/work-items/RE-002-node115-posix-recurrence/tzif-footer/check.py
    cargo test --offline --locked --manifest-path src/node115-base/Cargo.toml --test posix_recurrence

The shared transition-text comparator prints source hashes, compiler and
Capstone versions, readelf FDE bounds, registered relocation masks and all
raw differing offsets. Only source builds run. The reference adapter uses
vendored Chrono 0.4.38 on synthetic two-block files with no transitions and
a 1234-second fallback. Check January and July offsets for both versions,
every byte replacement and every strict prefix of seven footer seeds.

## Evidence

Change types: non-ui
Proof of change: In ELF VA coordinates 0x161ebe2 calls through slot 0x64dfca8 relocated to 0x16815e0, consistent with UTF-8 validation. The success path at 0x161ed2e checks nonzero length and both LF bytes independently. Helper 0x16285b0 uses mask 0x100003600 for ASCII whitespace, excluding vertical tab. A trimmed leading colon or a zero byte found by 0x161dd30 branches to 0x161eead. The empty path at 0x161ee9e skips the rule call. Otherwise 0x161ed9d feeds the trimmed slice to 0x16234e0 with CL set for tag 2.
Runtime logs: offline.log records the two existing vendor comparisons and helper disassemblies. tests.log retains focused Cargo results with workspace paths omitted.
Test results: Seven tests passed. At each of opt-level 0 and 3 all 40,106 inputs agreed, including 38,288 rejections, 62 blank and 1,756 rule cases. Both vendor FDEs matched outside registered fields. All 18 instruction mutations rejected.

## Results and limitations

Error stages are a projection. No error ABI, table decoding, helper byte
equivalence, new Rust identity or whole-ELF claim. No new registration or
gate requested. Next recover the two header and data block extents feeding
this suffix.
