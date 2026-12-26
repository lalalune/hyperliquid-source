# RE-001 · #3914 · AgentTracker JSON field names and unwind record

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `l1-shared`. Source base `e8622d3b0388aaf164e6d9a69a059125e80301e5`.
Read the captured ELF as data only. All addresses are ELF virtual addresses.

## Question and result

The [last sweep](../RE-001-i3914-l1-shared-list-data/unwind/results.tsv)
had no compiled record for the 11,895-byte reader at `0x40b9cd0`.
Its five field strings also had no data window. The Linux build reproduces
the [second JSON reader](../RE-001-json-agent-1ed1180/README.md) and
provides seven data comparisons covering 621 bytes. No new code window
or component gate is claimed.

## Evidence

Two ThinLTO builds produced the same unlinked [reader](../RE-001-json-agent-1ed1180/bodies.bin)
at file offset 11,662. Its full extent is `[0x40b9cd0,0x40bcb47)`.
The prior census records 11,120 raw equal code bytes. All 196 relocation
offsets, kinds and addends reproduce. The check allows only those fields
and the five checked TLS instruction relaxations in the code comparison.

Each row below comes from one complete, relocation-free Rust object section.
The compiler used R_X86_64_PC32 with addend −4. At every field offset the
reader executes a RIP-relative LEA into RAX. Adding the signed displacement
to the address after that operand gives the start of the named string.

| Field | VA | Bytes | Displacement offsets from reader start |
|---|---|---:|---|
| user_to_main_agent | 0x7c299a | 18 | 3102, 8965 |
| user_to_extra_agents | 0x7c29ac | 20 | 9117 |
| agent_to_user | 0x7c29c0 | 13 | 5047, 8809 |
| address_to_nonce_set | 0x7c29cd | 20 | 9431 |
| user_to_pending_agent_removals | 0x7c29e1 | 30 | 9274 |

[records.json](records.json) retains the object frame, CIE, exception
table and relocations. The [unwind comparison](../RE-002-node115-unwind-data-windows/)
finds the CIE by content and Rust personality at `0x103d604`. It computes
the CIE distance and the PC-relative start and exception-table fields at
offsets 4, 8 and 17 of the frame at `0x1289368`. All 84 bytes agree.
The exception table at `0x3271e4` has 433 bytes of payload and three
alignment zeros. The compiled range, CFA program, personality, action
and call-site records agree. The exception-table address is measured
from the target frame. The independent comparison is of the bytes at
that address. No data masks are applied.

## Reproduce

Linux x86-64, Rust 1.95.0, Python 3.14.10, pyelftools 0.33, Capstone
5.0.7, GNU binutils 2.47 and LLVM 23.1.5. From the repository root use
a fresh label under ignored work/. The three precursor builds reuse the
locked offline state harness and flags of the linked reader packet.
The probe enables overflow checks, opt-level 3, eight library and two
driver codegen units, ThinLTO and saved objects. No captured program runs.

```sh
p=research/work-items/RE-001-i3914-agent-json-unwind
bash "$p/rebuild.sh" reader115
python3 -B "$p/verify.py" --builds work/reader115/reader1 work/reader115/reader2
python3 -B "$p/verify.py"
python3 -B tools/run_tests.py --only tests/test_l1_shared_agent_json_unwind_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first pass on this host gave 11,707 bytes. The ELF replay needs
local crate names. The [jump-table packet](../RE-001-i3914-l1-shared-jump-table-data/)
already maps those symbols. Its helper expects rustfilt and a toolchain
llvm-dis, unavailable here. The scratch copy uses c++filt in hash-free Rust
mode and system llvm-dis. All 21 symbols mapped uniquely. The saved inline
decisions are unchanged. Both final builds share the dependency build.
Only the relocated symbol spelling can vary across checkout paths.
The [build log](offline.log) and [offline replay](replay.log) include
individual corruptions of all seven references and of the CIE, frame
and exception table. The replay checks committed records. Rebuilding
also checks their derivation from the compiler.

## Limits

The direct caller sites at 0x3efd76b and 0x4090ec9 are documented in the
reader packet. The target-specific TLS offset, links to the peek_error
helper, and independent link placement remain outside this data result.
The next data question is whether the reader's LocalKey at `0x647b330`
can be linked to its compiled accessor. The [six-word study](../RE-006-i3915-randomstate-localkeys/)
explains why the relative pointer alone earns no data-window credit.
