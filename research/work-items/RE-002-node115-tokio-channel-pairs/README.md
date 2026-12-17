# RE-002 #3929 · MPSC receiver cleanup variants

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only. No captured or local probe executable was run.

## Evidence and limits

The [old twin audit](../RE-001-node115-foundation-fde-twins/rule-h-component-before.json) withdrew 20 aliases of the [forwarder receiver](../RE-011-i3922-forwarder-response-drops/) at 0x174d520. That canonical's +8 direct call reaches a 1,516-byte Drop method. The [previous receiver comparison](../RE-002-node115-tokio-hyper-receiver/) recovered a separate compiler section for 0x2e893d0 with a 735-byte Drop method. Both existing assignments remain unchanged.

The [checker](compare.py) takes 18 fresh 90-byte comparison sections from actual Rust objects. The two build configurations use the same Hyper 0.14.16 and futures-channel 0.3.31 source graph. Each window has its own physical section identified by object SHA-256 and section name. The larger build uses the [RecvStream link map](../RE-002-node115-tokio-recv-stream/) to distinguish repeated local symbols. The second build supplies a unique typed `Receiver<hyper::common::never::Never>` symbol. No retired twin ID is reused.

| Typed compiler input | Direct Receiver::drop | Indirect Arc::drop_slow | Comparisons |
| --- | --- | --- | --- |
| Result<Bytes, hyper::Error> | 1,357 B | 337 B | 11 |
| Result<Bytes, hyper::Error> | 735 B | 337 B | 5 |
| hyper::common::never::Never | 709 B | 275 B | 2 |

For every admitted wrapper, the compiler section for each helper agrees outside its own declared relocations. The checker also confirms that +38 and +72 use one slot, +80 targets the unwind PLT entry, and +86 reaches the 20-byte panic helper with the expected 36-byte message. The [records](records.json) include all eleven observed helper comparisons. None receives another comparison window.

The 18 [unlinked sections](bodies.bin) agree at 1,278/1,620 raw positions. All 1,260 bytes outside the 90 fields agree. The retained [locally linked wrappers](local.json) also agree at 1,278 positions. Zero wrappers are raw-equal. Every field remains unresolved. The comparison uses compiler output as emitted, with no predicted or copied operands.

The wrappers alone cannot identify the payload type. The two different helper pairs support different compiler specializations. Equivalent payload layouts remain possible. Within each group the checker pairs wrappers by local and target order. This convention cannot recover original codegen-unit order. The node contains more distinct Drop destinations than the probe. Their physical identity and deeper references remain open.

At 0x16f49a0 even the unlinked wrapper agrees outside all five fields, but its helper at 0x1714b80 spans 712 bytes against the 709-byte candidate. This stays unregistered. The [offline log](offline.log) retains that failure and the 1,260 literal mutations and 90 omitted-field controls.

## Replay

Run from the repository root with cached dependencies, Rust 1.95.0, LLVM's linker, GNU readelf and objdump, Python 3.11 or newer, pyelftools 0.33 and Capstone 5.0.7. Use fresh directories for new builds. The RecvStream and bounded sender roots can be reused without `--build`.

```sh
p=research/work-items/RE-002-node115-tokio-channel-pairs
(cd "$p" && sha256sum -c MANIFEST.sha256)
for tag in a b
do
    python3 -B "$p/compare.py" --build --target-dir "work/channel-large-$tag" --default-dir "work/channel-default-$tag"
done
```

Both retained pairs passed `--strict-local`. Default replay independently validates symbols, object sections and each executable before comparing deterministic evidence.
