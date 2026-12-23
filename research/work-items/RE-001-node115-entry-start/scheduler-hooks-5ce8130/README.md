# RE-001 #3929 · Which scheduler fields survive a failing release?

Foundation and node-runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 078651042224bf6f929953a25abb58be171d9f37.

## Reproduce

Run at root on Linux x86-64 with rustc 1.95.0 (sysroot only), readelf
2.42, Python 3.12, pyelftools 0.33 and Capstone 5.0.7.

```sh
d=research/work-items/RE-001-node115-entry-start/scheduler-hooks-5ce8130
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >/tmp/hooks.log && diff -u "$d/offline.txt" /tmp/hooks.log
```

The prior trailer replay authenticates the caller chain and both shared
cleanup targets. Static ELF reads only. Two rustc --edition=2021
--crate-type=cdylib -O --emit=obj builds, plus rustc --edition=2021
--test on synthetic inputs. See offline.txt for hashes, FDEs, VA
disassembly, call-site rows, relocations and compared bytes.

## Evidence and inference

Previously the +32 release stopped at slot 0x64dfdb8. In 0x15e4ea0
the final decrement passes the field address to 0x5ce86d0..0x5ce8855.
Its LSDA at 0x403478 distinguishes five interrupted calls.

| Field relative to allocation | Landing VA | Remaining pair work |
|---|---|---|
| +0x100 | 0x5ce87f2 | both |
| +0x240 | 0x5ce87ed | both |
| +0x238 | 0x5ce87e8 | both |
| +0x200 | 0x5ce87be | second only |
| +0x210 | 0x5ce87b9 | neither |

The first three converge at 0x5ce881b and pass allocation+0x200 to
0x5ce8130..0x5ce81a6. The pair steps by 16 bytes. Both optional
pointers decrement only when present. The final count dispatches via
0x64e17c8, another relocation to the trailer's 0x5ce8580. The mandatory
+0x238 field instead uses 0x64e17e0 to 0x5ce8b70. The pair's first
throw enters 0x5ce8179 and still visits the second field. A nested
throw reaches 0x5ce81a0. The normal second release tail jumps.

## Comparison and limits

Independent hooks.rs matches 103/118 raw and 118/118 placed bytes,
zero masks, 118 single-bit changes rejected. All 28 LSDA bytes at
0x403400 agree. Five null, retained, final and panic cases check both
counts and second dispatch. Omitting second cleanup would fail the
two-final case. Valid pointers and release/acquire ordering are model
assumptions. Hook names and metadata meaning are unproven. Tests
substitute the last-release routine. No concurrent or runtime claims.
Both windows are already registered. Recommend linkage annotations only,
no gate or new byte credit. Next compare the complete owner and its
exception table with independent Rust destruction order.
