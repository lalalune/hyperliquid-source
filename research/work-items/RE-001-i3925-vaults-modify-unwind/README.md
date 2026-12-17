# RE-001 #3925 · Vault::modify cleanup ownership

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. MIT. Baseline `d3234f7d78`.

The [prior behavior replay](../RE-001-node115-vaults-behavior-gates/README.md)
stopped before the 31 instructions at 0x44ad959..0x44ad9d4. Which strings
would this frame release if a protected call unwound?

## Observations

The 2,468-byte FDE beginning 0x44ad030 uses rust_eh_personality and
the LSDA at 0x33ba38. Its eight ranges have no type filters. Seven name
a cleanup target. The last has no landing pad. [offline.log](offline.log)
retains the raw table, protected call bytes and every observed release.

| Call sites | Landing pad | Action strings with nonzero capacity |
| --- | --- | --- |
| 0x44ad198, 0x44ad1e4, 0x44ad946 | 0x44ad986 | Description then name |
| 0x44ad598, 0x44ad5a9, 0x44ad748, 0x44ad759 | 0x44ad986 | Already transferred, neither released |
| 0x44ad6b8, 0x44ad876 | 0x44ad984, 0x44ad982 respectively | Already transferred, neither released |
| 0x44ad217, forced case only | 0x44ad959 | Install empty parent, then description and name |

The first three rows cover 51 conditional unwind outcomes at nine sites.
At 0x44ad989 decrementing the high-bit sentinel produces a low-63-bit
mask. The tests at 0x44ad98c and 0x44ad9ac reject absent and zero-capacity
strings. The bytes at rsp+0x14 and rsp+0x10 also gate the releases.
The deallocator calls at 0x44ad9a6 and 0x44ad9c6 use GOT 0x64df4a0
(0x635de30), flags zero, and capacities 64 and 32 in the allocated
fixtures. The original exception reaches _Unwind_Resume via PLT 0x63f0a50.

The remaining nine outcomes are **synthetic controls**. The normal
conversion guard at 0x44ad137 requires zero. Without a change to that
word the unsigned comparison at 0x44ad20d skips 0x44ad217. Only to test
the distinct landing pad, the interpreter supplies tag 2 and nonzero
tree fields at that second comparison. The landing pad writes 2, 0, 0
at offsets 0, 8 and 24, consistent with completing a Rust assignment
whose previous value panicked during drop. This does not establish that
a real input can take that branch.

## Method and limits

The verifier derives the call mapping from the LSDA using return PC
minus one. It inherits the prior ModifyRig fixtures and hook boundaries,
interprets the caller from entry and substitutes the selected cleanup
edge at each protected call with a synthetic exception in RAX. The probe
uses Rust ownership, assignment and unwinding on synthetic data. Its Drop
observer reports nonempty allocations before catch_unwind returns.
Two isolated Rust 1.95.0 release builds agree on the executable hash and
outcomes. Reversing either cleanup branch in the interpreter changes
60/60 outcomes. In the log the prefix is the parent flag, D is description
and N is name. The two input columns are optional capacities.

This tests conditional cleanup, without invoking the captured binary,
a real unwinder on its frames, or the allocator. Whether a given callee
can actually unwind remains unknown. The complete caller still needs
an independent compiled match. No relocation masks, registered windows
or gate changes.

## Replay from the repository root

Use Python 3, Capstone, pyelftools and Rust 1.95.0.

```sh
p=research/work-items/RE-001-i3925-vaults-modify-unwind
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml --test vault_modify_115
python3 -B tools/vaults_registry_i3925.py --overlaps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
