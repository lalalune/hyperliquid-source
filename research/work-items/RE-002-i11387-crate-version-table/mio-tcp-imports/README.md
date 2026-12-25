# RE-002 #11387 · Mio TCP imports and connect cleanup

Transport dependency, Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2cf2080ba744ff67215e650b34be837da79db7bc`.
All addresses are pre-load ELF VAs. Static, packet-only.

## Evidence

Change types: non-ui

Proof of change: [Earlier locked comparison](../../RE-002-node115-i11387-a/README.md)
excluded relocation fields. This replay computes each field from the fresh
object's symbol, type, addend and destination, with no masks. The 16 GOT
references use unique GLOB_DAT slots, including accept4@GLIBC_2.10 and seven
other imports at GLIBC_2.2.5. The two PLT32 fields use the verified
_Unwind_Resume@GCC_3.0 PLT stub and a conditional local placement below.

| Complete FDE | Start | Object equal | Placed equal |
|---|---|---:|---:|
| TCP accept | 0x475b050 | 248/260 | 260/260 |
| Listener bind | 0x475b3f0 | 277/305 | 305/305 |
| Stream connect | 0x475b2e0 | 239/271 | 271/271 |

Runtime logs: [offline.log](offline.log) includes both byte streams, every field,
and decoded caller examples. The call at 0x2afb455 is direct. Bind and
connect callers use RELATIVE slots. FDE extents are rechecked against
.eh_frame. Connect's augmentation points to 0x34d634. All 16 compiler
exception-table bytes agree. ULEB call-site entry cc01 05 fc01 00 covers
+204..+209 exclusively, the drop call, with cleanup +252 and no catch.
The following entry covers the remaining 62 bytes without a landing pad.

The local drop symbol is assigned the earlier 0x475b210 placement. Its
172-byte definition differs in extent from the 206-byte target. Connect
equality is conditional on that placement. No drop, runtime binding,
vtable, full unwind or unique release claim. No new coverage or gate.
Next compare the Unix pair exception data and both candidate source records.

## Reproduce

Test results: Two fresh locked offline builds of the MIT Mio 1.2.5 package
from src/hl-node (libc 0.2.191, release opt 3, overflow checks, 16 CGUs,
lto=false, unwind) produced identical logs. The compiler and tool versions,
features and exact Cargo invocation are in the log. No captured execution.
24 independent boundary and relocation byte flips and a changed LSDA byte
fail equality. From the checkout root with the #115 FDE index present

```sh
P=research/work-items/RE-002-i11387-crate-version-table/mio-tcp-imports
python3 -B "$P/replay.py" >work/tcp-check.log
diff -u "$P/offline.log" work/tcp-check.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

make doctor passed. On the untouched base make verify failed the packet
digest for src/node115-agent-erase-state/nonce.rs and make catalogue-check
failed the overlapping window check in tools/byte_progress.py:498.
