# RE-012 · Which callback does the startup vtable dispatch?

Node-runtime #3927. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit f6f596050c. All addresses below are linked ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The [entry checkpoint](../RE-017-entry-checkpoint-115/)
traced an indirect call. This comparison identifies the missing five-byte
FDE in the [runtime inventory](../RE-012-node115-node-runtime-mapped-inventory/)
as std's __rust_begin_short_backtrace instantiation. A caller-supplied
function pointer goes through RDI. The code allocates one stack word, calls
the pointer and releases the word before returning. Only this library
dependency is registered. The two 13-byte callers and entry bridge
already have comparisons elsewhere.

| Role | rustc build | Node #115 |
| --- | --- | --- |
| C entry and descriptor | 0x1ff90, 0x4fd60 | 0x2cef8f0, 0x6440b48 |
| FnOnce vtable shim at +24 | 0x1ff70 | 0x292e230 |
| Shared closure at both +32 and +40 | 0x1ff50 | 0x292c5c0 |
| Indirect callback | 0x1ff60 | 0x2c7bb70 |

The descriptor address is a RIP-relative lea (PC32 in the emitted ELF).
Both tables have null drop, size eight and alignment eight. Each slot has a
RELATIVE relocation, checked against its expected destination and against
the compiler's emitted R_X86_64_64 records. Each shim loads closure word
zero and calls the same callback via E8 (PLT32). Both shims clear EAX on
normal return. The two calls resolve independently and match outside
their four-byte fields. No shim contributes new bytes.

The four paired FDEs use the same raw CIE and have no LSDA. Each starts
with CFA = RSP + 8, increases the offset to 16 after the one-byte push
and restores 8 just before ret. The linked entry FDE has extra trailing
DW_CFA_nop padding. records.json retains both sets of unmodified frames,
including lengths, CIE references and initial PC encodings.

Test results: Both builds of startup.rs give the same complete ELF.
The callback matches 5/5 bytes without a mask. Both callers match 9/9
non-relocation bytes. Sixteen mutations cover the five callback bytes,
two layout words, three dynamic method slots, two calls and four CFA
offsets. The unit tests decode the retained descriptor, call and CFI data.

Runtime logs: [offline.log](offline.log) and [records.json](records.json).
Replay from the repository root with Python 3 and the Linux x86-64
rustc 1.95.0 sysroot. The probe has no external crates or allocator
requirements. Neither binary is executed.

```sh
p=research/work-items/RE-012-node115-runtime-low-start-callback
python3 "$p/verify.py"
python3 -m unittest tests.test_node115_runtime_low_start_callback
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The probe supplies an empty unit-returning main. The function pointer
passed as data differs between programs. No application main, entry
bridge, lang_start_internal, dynamic execution count, or process exit
behavior is claimed. No gate change. The next open question is which
initialization paths in the node's application thunk return normally.
