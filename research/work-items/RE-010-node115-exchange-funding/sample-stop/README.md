# RE-010 #3919 exchange sampling at interrupted collection

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2cf2080ba744ff67215e650b34be837da79db7bc. MIT. Static analysis only.

## Reproduce

From repository root with the locked crate and tools in results.txt

```bash
q=research/work-items/RE-010-node115-exchange-funding/sample-stop
bash "$q/run.sh" >work/stop.txt
cmp "$q/results.txt" work/stop.txt
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: Sampling::sample required a returned list for every pair.
Sampling::try_sample in src/node115-funding-read-reset/sampling.rs exposes
the first unreturned collection as Err. tests/sample_stop.rs connects an
oracle bounds error after a successful element to this boundary and checks
a same-bucket retry. The logical error is an inference about how to expose
a snapshot in Rust. No native error return or post-unwind state is assumed.

Runtime logs: results.txt includes linked ELF VA FDE ranges, selected bytes,
source hashes and raw traces. The two caller fragments begin at 0x54b73ff
and 0x2be0629. Stores at 0x54b7501 and 0x2be072b advance +0x4170 before
calls at 0x54b76c4 and 0x2be08f4. Earlier returned rows already have their
payload and length stores at 0x54b7714..1f and 0x2be0944..4f. The +0x4208
and +0x4214 dates still have their original words at each call.

Test results: paired-sampling's static fixture supplies list, allocation,
diagnostic and lookup boundaries. Its obsolete oversized reset request
0x22000 exceeds the evaluator's 0x20000 heap. Replay uses the full valid
heap locally. The hook stops before the selected list stub. Both callers
agree on 256 inputs including 56 stops, 128 skips and 72 normal completions.
Columns are owner triple, period, last bucket, two lengths, sentinel mask,
initial date, stop index, outcome (0 skip, 1 complete, 2 stop), bucket,
diagnostic and call counts, six endpoint words and length-prefixed row
words. Both Rust builds match all rows and pass ten tests each. Changing
the payload source to RBX in each evaluator trace changes both prior rows.
Baseline make verify failed on unrelated src/node115-agent-erase-state/nonce.rs
packet digest after successful input verification.

No compiled byte match, masks, auxiliary map identity, cleanup, registration
or gate claimed. Next verify the split decision feeding the list collector.
