# RE-001 #3929 · Who releases the launch trailer on stage failure?

Foundation and node-runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b8afcd7ea49abccb74147479bf1540bc8958a53f.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33, readelf
2.42, rustc 1.95.0, sysroot only. Run at repository root.

```sh
d=research/work-items/RE-001-node115-entry-start/trailer-release-15ded90
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >/tmp/trailer.log && diff -u "$d/offline.txt" /tmp/trailer.log
```

Replays [stage cleanup](../stage-cleanup-15dc090/README.md) and its
caller chain. Static ELF reads only. Compiles trailer.rs twice using
rustc --edition=2021 --crate-type=cdylib -O --emit=obj. Executes only
synthetic Rust tests (rustc --edition=2021 --test). offline.txt records
complete VA disassembly, FDEs, relocation types and destinations, raw
comparisons, object digest and LSDA bytes.

## Linkage observations

The prior deallocator comparison left the +171 call unresolved. In
0x146fa10 and 0x15e4ea0 a stage failure enters +164, saves the exception
and passes cell+80 to 0x1471d30 and 0x15ded90 respectively. The parent
also runs this logic inline on success. Its +71 and +150 calls resolve
to 0x64dfdc0. The earlier +21 release uses adjacent 0x64dfdb8 instead,
which points to 0x5ce86d0.

Both trailers dispatch via the optional table at +16, slot +24, with
data +24. A throw at +20 lands at +66. Both exits check the pointer at
+32 and decrement its strong word if present. Last release passes the
address of that field through 0x64dfdc0 to 0x5ce8580. Failure during
the exceptional release reaches +105 via action 1, then 0x64df4c0
resolves to panic_in_cleanup at 0x1680cab.

The catalogue's EVM Arc entry thus has a foundation caller. Its indirect
payload drop at +40 lands at +130 on unwind and calls the Tokio driver
Weak entry 0x5ce7e00. Both paths skip the all-ones sentinel and only
free on the final weak decrement at allocation+8. The normal path
caches alignment before drop. The unwind helper loads it after the
decrement. Computing alignment eagerly in the latter moved the load
to +6 and failed comparison. Both storage releases use 0x64df4a0.
An EVM-specific dynamic payload cannot be inferred from this sharing.

## Independent Rust comparison

| Complete FDE VA | Raw | Placed | Relocation offsets |
|---|---:|---:|---|
| 0x1471d30..0x1471d9f | 95/111 | 111/111 | 54,93,101,107 |
| 0x15ded90..0x15dedff | 95/111 | 111/111 | 54,93,101,107 |
| 0x5ce8580..0x5ce8618 | 142/152 | 152/152 | 120,140,148 |
| 0x5ce7e00..0x5ce7e50 | 77/80 | 80/80 | 75 |

No masks. Both 28-byte trailer exception tables and the 13 meaningful
slow-path bytes agree. Tested one bit change at every byte (454).
Five synthetic count cases cover retained and final references and
payload panic. Four layouts check size, flags and sentinel suppression.

Waker and shared ownership are Rust interpretations. The last external
symbol is assigned the observed slot. slow is compared independently.
Tests substitute slow and a recording free. Valid live pointers, static
metadata and valid alignments are assumed. Release/Acquire ordering is
a model choice. No dynamic callback identity, concurrency proof, original
linker graph or whole-node equivalence. Recommend shared-use annotations
only for these four existing windows. No new byte or gate credit.
Next trace cell+32 through 0x5ce86d0 and compare its unwind release.
