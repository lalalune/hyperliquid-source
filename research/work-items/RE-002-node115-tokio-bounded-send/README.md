# RE-002 #3929 · Hyper bounded sender and AtomicWaker

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All checks are static. Neither the captured node nor a locally linked executable was run.

## Question and result

The [same-extent census](../RE-002-i3929-harness-same-extent-census/) had a 962-byte candidate for `futures_channel::mpsc::BoundedSenderInner<T>::try_send` at 0x2e98e70. Six non-relocation bytes disagreed. Can the same two version changes that explained the [sender cleanup](../RE-002-node115-tokio-futures-senders/) also explain the different wake instruction in this function?

[The retained probe](../RE-002-i3929-hyper-fork-tracing-log-census/harness/) uses Hyper 0.14.16 with H2 0.3.26 and tracing. The control rebuild uses the original lock. [The alternative lock](Cargo.lock) changes only futures-channel and futures-core from 0.3.34 to 0.3.31. The script checks both lockfiles and all harness sources. The version pair is sufficient for this comparison. It does not identify the entire dependency graph or the source revision of the target Hyper fork.

| Build | Raw bytes equal | Non-relocation bytes equal | Change at +519 through +524 |
| --- | --- | --- | --- |
| 0.3.34 control | 838/962 | 828/834 | xor and xchg |
| 0.3.31 candidate | 844/962 | 834/834 | lock and |

Both comparisons cover the complete unwind FDE. The candidate uses the unmodified rustc ThinLTO section. The 32 original four-byte relocations account for 128 bytes, including 118 raw mismatches. They all remain unresolved. No target operand enters the local build. The real local executable independently agrees outside those fields and is also unequal byte for byte.

The two panic string references and four direct helper comparisons support the sender identification. The helpers are the 521-byte poll_unparked at 0x2e98c60, 85-byte guard drop at 0x2e998d0, 220-byte Result<Bytes, hyper::Error> drop at 0x2e997f0 and 82-byte PoisonError drop at 0x2e995f0. All four agree outside their own compiler relocation fields in both builds. Three calls reach the same Result drop. These are controls only. No helper receives separate credit. Allocator implementation, Arc aliases, data placement and final linker identity remain open.

## Replay

Use rustc 1.95.0, GNU readelf, Python 3, pyelftools 0.33, Capstone 5.0.7 and a prepopulated Cargo cache. This command requires two fresh paths and uses only offline locked Cargo builds.

```sh
p=research/work-items/RE-002-node115-tokio-bounded-send
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/compare.py" --build --target-dir work/bounded-send-a --negative-dir work/bounded-send-control
```

Omit `--build` to reuse roots. Two independent 0.3.31 builds and the 0.3.34 control passed `--strict-local`. This additional option pins [all local object and executable details](local.json). Normal replay compares each local link with its own compiler inputs and requires identical deterministic [evidence](records.json) and [object bytes](bodies.bin). The [offline log](offline.log) reports the alternate comparison and negative tests for every non-relocation byte and every omitted field. The historical rejected body and target hash are independently pinned.
