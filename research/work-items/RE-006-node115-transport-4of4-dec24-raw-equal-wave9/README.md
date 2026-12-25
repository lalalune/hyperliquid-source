# RE-006 #3911 · Blind relocation placement of 4 transport windows, wave 9

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; neither the node nor a harness program is run.

Question: do the compiled bodies of these registered windows equal #115 in every byte, relocation fields included, when
the fields are placed without reading the windows?

## Result

4 windows, 1,420 bytes, are equal to #115 after blind placement ([records.json](records.json), [placed.bin](placed.bin)).

| Window | Bytes | Function | Harness |
|---|---:|---|---|
| 0x2ceda40 | 525 | metered send of the listener task | [metered-sends](../RE-006-i3911-transport-dec24-metered-sends/) |
| 0x2cedc50 | 424 | metered send of the execution state view | same |
| 0x2caaf60 | 273 | drop of the cancelled `Stream::connect` | `request-inlined` of the [unwind closure](../RE-006-node115-transport-unwind-closure-dec24/) |
| 0x4773ef0 | 198 | error message of the JSON branch of `savep` | [harness/savep](harness/savep/) |

No registry entry and no gate is changed. The windows belong to other shards; their owners can take the result over.

## Finding: the path of `savep` is a `&str`

0x4773ef0 is registered as a twin of the reader's error closure 0x47739c0. The code of the two is the same, but 0x4773ef0
is called by the writer 0x4773b90, and its fields differ in two places. It names the message `savep `, and it formats its
path with the `Display` of a `&str` (0x47735c0 loads the pointer from offset 0), where the reader formats a `String`
(0x4772ba0 loads it from offset 8). [harness/savep/model/lib.rs](harness/savep/model/lib.rs) has such a closure, and all
twelve fields are placed.

## Method

The windows are `0xCC` in the image that the placement reads. The rules are those of
[wave 8](../RE-006-node115-transport-4of4-dec24-raw-equal-wave8/) and the waves before it; none is new. `stated` uses
these identities, each established on the body of the function itself:

| Function | Identity | Packet |
|---|---|---|
| 0x2c995f0 | release of the listener's 64-byte event | [listener-event](../RE-008-node115-listener-event/) |
| 0x2ca03a0 | drop of `PeerView` | [consensus-identity-batch-17](../RE-008-node115-consensus-identity-batch-17/) |
| 0x26ead80 | drop of tokio's `PollEvented` | [tokio-io-release-link](../RE-002-node115-tokio-io-release-link/) |

## Limits

- `stated` is weaker than the other rules. I looked the identities up after a trial had shown which callees were not
  placed and where the windows lead. The rule shows that the windows agree with the other packets; it does not find the
  callee independently. It places 5 of 43 fields, in three windows.
- The harness has two closures with the code of 0x4773ef0. The one whose message is `savep ` is selected by that text,
  which I know from #115.
- Left out: 0x1505980 and 0x17409d0 have the code of 0x4773ef0, but the nearest copy of the `&str` formatter is not
  theirs. 0x50dd140 also places completely, but only with the identities of 0x159fca0 and 0x582a220 taken from the window.
- The types of the harnesses are stand-ins with the layout of the originals. Equal code does not prove source names.

## Reproduce

```sh
python3 research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave9/verify.py --rebuild --self-test
```

This compiles three harnesses twice with rustc 1.95.0, each with an empty `CARGO_HOME` and no registry source, places
them and compares with the records, in about two minutes. Without `--rebuild` it checks the stored records in seconds.
[offline.log](offline.log) is the output.
