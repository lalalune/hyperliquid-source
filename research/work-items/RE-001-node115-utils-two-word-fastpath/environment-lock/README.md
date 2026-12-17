# RE-001 #3929 — place both Unix environment callbacks using the spawn lock

Foundation and node-runtime linkage, rust-std dependency. Linux x86-64
node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Built on 7679206001d93b85f2e933d6545699ce329eaca5 and rechecked on
45f7ae21fb6ff961788b1c13e01143f1d6a032cb. MIT analysis. Compiler text
retains Rust Project Developers MIT OR Apache-2.0 terms.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, GNU binutils 2.42, rustc
1.95.0 (59807616e). From repository root with cached dependencies

```sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/environment-lock
mkdir -p work
bash "$q/build.sh"
python3 "$q/check.py" >work/env.log && cmp work/env.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) contains ELF VA ranges from
readelf -wf, source and linked hex, hashes, every field and controls.
Two offline builds of the [adapter probe](../cstring-adapters/) in
separate Cargo target directories agree on reader text and relocations.
Writer text is extracted from the installed rustc rlib, a single
published artifact. Neither build reconstructs std from source.
No target or probe ran.

Proof of change: the previous adapter calls the getenv reader through
a PLT32 field at 0x5c78aa0 + 53. Prior [writer observations](../../RE-012-snapshot-env-write-lock-115/README.md)
and [reader linkage](../../RE-002-node115-unix-env-lookup-linkage/README.md)
did not supply this pair of complete linked comparisons.

The independent Command::spawn FDE starts at 0x5c84a40. In the 47 bytes
at 0x5c85ed9, load and locked cmpxchg resolve to 0x64ffff0, movzx
to 0x64ffff8 and ff15 to fork GLOB_DAT at 0x64ec740. The installed
spawn section at +0x327 has the same ordered ENV_LOCK, ENV_LOCK,
ENV_LOCK+8 and fork references. This identifies a 12-byte BSS object,
confirmed by the ThinLTO symbol size. The spawn function itself has
different branch distances and is excluded from equality counts.

Apply S + A - P to 14 lock references, including the writer's final
+3 addend for a byte store with a trailing immediate. Resolve remaining
imports by name, PLT and registered helper addresses through unique
RELATIVE slots. Reuse the two panic bindings from the digest-checked
RE-002-node115-tracing-subscriber-link disjoint witnesses. Each lock
reference shifted by eight, each other reference shifted by one, and
each first opcode flipped separately fails full equality. No masks.

## Controller handoff

Replace these existing dependency rows using the final hex and SHA-256
on each ID line in offline.log. Before counts use std-census for the
writer and thinlto-constant-references for the reader.

| ID | ELF VA half-open | Fields | Before | After |
|---|---|---:|---:|---:|
| node115-std-5c80b30 | 5c80b30..5c80c5a | 13 | 259/298 | 298/298 |
| node115-thinlto-5c81950 | 5c81950..5c81a7f | 18 | 279/303 | 303/303 |

63 additional equal bytes. No new extent, first-party or full-gate
claim. Helper addresses are placement inputs. Thread scheduling,
runtime effects and whole ELF identity remain untested. Next isolate
the remaining non-lock relocations in the spawn caller.
