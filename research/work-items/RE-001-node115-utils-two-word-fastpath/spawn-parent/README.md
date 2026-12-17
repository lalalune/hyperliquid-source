# RE-001 #3929 — place the complete Unix Command::spawn parent

Foundation rust-std dependency, Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working and registry revision 49544a6dfe177df7be0ea829752b8b419f0ebd8e.
MIT analysis, rustc sysroot compiler text MIT OR Apache-2.0.

## Evidence

Change types: non-ui

Test results: repository root, GNU binutils 2.42, Python 3.12, rustc
1.95.0, cached locked Cargo dependencies. The first offline attempt
lacked axum. Populate the cache from crates.io if needed with cargo
+1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path
research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml.

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/spawn-parent
bash "$q/../spawn-signal-exec/build.sh"
bash "$q/build.sh"
python3 "$q/check.py" >work/parent.log && cmp work/parent.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) records the locked harness
hashes, FDEs, original and placed compiler bytes, differences, bindings
and controls. No probe or target execution. Two independent sv1 target
directories reproduce the [original census](../../RE-002-node115-thinlto-std-vendor-census/)
section and identical relocation lists. The minimal probe still gives
10681 bytes and supplies only the separate [result cleanup](../spawn-write-result/).

Proof of change: at ELF VA [0x5c84a40,0x5c870b9) the sv1 compiler
has 9113/9849 equal bytes. Retain 151 already placed four-byte operands
from the hash-pinned [compiled baseline](../../RE-002-node115-thinlto-constant-references/)
at its exact compiler relocation offsets. This baseline has 9577/9849
equal bytes. Resolve the other 84 fields with S+A-P, including 50
PLT32, six GOTPCREL and 28 PC32. No masks. All 9849 bytes now agree.

* Match direct peers by registry or census name, expanding the long
  remove_leaf_kv reference via objdump. Use unique RELATIVE entries
  restricted to .got for indirect references. Peer FDE checks establish
  placement. Some peers still have their own unresolved internals.
* Two [startup stores](../spawn-signal-exec/) pin the signal flag.
  The immediately preceding 12-byte ENV_LOCK and forward aligned .bss
  section sequence predict the pidfd cache at 0x6500058 and panic count
  at 0x6500090. The layout assumption is tested by all corresponding
  instructions, including lock flag accesses at +8.
* The stack overflow drop handler at 0x5ca3900 shares two compiler
  symbols. Its LEAs select the assertion and file descriptor among
  repeated copies. The unique addr2line unit.rs descriptor followed
  by the adjacent compiler section predicts 0x64c3170 for another
  repeated location. NOEX is unique within .rodata only. File offsets
  equal VA minus 4096 for text, VA for rodata and VA minus 8192 for
  descriptors. Reject an alternative identical location, each +1
  displacement individually, truncation and an opcode change.

## Controller handoff

Replace node115-thinlto-5c84a40 using the linked hex line and SHA-256
a8dfe0b5daddd1ddc3f7df2373b48ab19981b555cff08d8e9413d31e42338933.
Gain 272 equal bytes within the existing extent. No first-party,
runtime, full linkage or acceptance gate claim. Next resolve the
glibc version predicate called before the fork fallback.
