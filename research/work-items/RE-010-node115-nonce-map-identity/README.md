# RE-010 #3914: the admission callers' nonce map is the decoded `address_to_nonce_set`

- Component ID: `l1-shared` (issue #3914). This links `RE-010-node115-nonce-ring-persistent-vectors`
  (the five slot callers and the wrapper `0x4228310`) to the `address_to_nonce_set` decoder of
  `RE-004-node115-nonce-key-decode` and `RE-010-node115-nonce-tuple-target-vectors`.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `adbbf1e7c`. No reference source is used.
- Claim status: static observations of the target bytes, decoded by the shared `tools/x86_115.py`
  decoder. Field names and data flow are derived by `verify.py`. Nothing is executed.
- Scope included: the five callers, the row lookup `0x3be7e80`, the AgentTracker serializer
  `0x4d6fce0`, the two exchange serializers `0x5480950`/`0x5481900`, direct calls from the AgentTracker
  JSON deserializer `0x1ed1180..0x1ed3f0e` to the member decoder, and the deserializer's member save and
  success path. Fifteen functions are checked as exact FDE extents, and the two slot relocations are checked.
- Scope excluded: execution, the exchange-level deserializer, the sequence form of the tracker, hash
  values and table contents (run in `action-wire-nonce-admission-115`).

## Question

Do the five callers of slot `0x64e7ef0` read and update the map that the AgentTracker decoder fills from
the `address_to_nonce_set` member? If they do, the decoded member replays into admission state at restart.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-nonce-map-identity/verify.py
```

`verify.py` checks the digest, FDE extents and slots, derives the facts below, compares them with
the claims and with `facts.json`, and reruns the analysis under six one-byte patches. It takes about 1 s.

## Evidence

1. Callers. `0x2c766e0`, `0x54848e0` and `0x560dca0` load `rdi = ctx + 0x3af0`. `0x54851a0` and
   `0x560dbb0` load `rdi = ctx + 0x4660`. Each keeps `rdi` until it calls slot `0x64e7ee8` (`0x3be7e80`).
   It then moves the returned row (`rax`) to `rsi`, and nothing else writes `rsi` before the call to
   slot `0x64e7ef0` (`0x4228310`). `0x4660 - 0x3af0 = 0xb70`, which is the layout-B shift reported by
   `RE-008-abci-state-fields-115`. The counters (`+0xb40`, `+0x16b0`) differ by the same amount.
2. Lookup `0x3be7e80`. From the tracker it loads only `+0xe0` and `+0xe8` (entry pointer and length) and
   `+0x110` and `+0x118` (passed to the hash `0x4717440`). It passes `+0xf0` to the table find
   `0x3ee6e80`. On a miss it passes `+0xf0` and `+0xd8` to the insert `0x3ec72b0`, with the value
   `{0, 8, 0, 0}` (an empty deque). Rows are 64 bytes (`shl 6` on both paths). The map it uses is the
   72 bytes at tracker `+0xd8..+0x120`.
3. Serializers. `0x4d6fce0` writes five named fields from these tracker offsets:
   `user_to_main_agent` `+0x0`, `user_to_extra_agents` `+0x48`, `agent_to_user` `+0x90`,
   `address_to_nonce_set` `+0xd8` (name at `0x9169a3`, 20 bytes, serializer `0x52d8d30`) and
   `user_to_pending_agent_removals` `+0x120`. Both exchange serializers write `agent_tracker`
   (`0x92959c`). They then call `0x4d6fce0` with `rsi = r15 + 0x3af0` (`0x5480e36`) and `r15 + 0x4660`
   (`0x5481de6`).
4. Calls. `0x1ed1180` is called at `0x1d81d5f` (in `0x1d7f620`) and at `0x1f2c2fd` (in `0x1f2bd40`). It
   calls the member decoder `0x1e2e860` at `0x1ed1953` (object form) and `0x1ed2a5b` (sequence form).
   `0x1e2e860` calls `0x2b54560` at `0x1e2e925`. That function calls the tuple reader `0x1ddf3b0` at
   `0x2b54606` and `0x2b6c660` at `0x2b546a7`.
5. Data flow in `0x1ed1180`, word by word and symbolic. After the object-form call, `0x1ed1958..0x1ed19fa`
   stores the nine words that the decoder wrote at `rsp+0x240` into `rsp+0x3b8..+0x400`. It also stores
   the first word into the presence slot `rsp+0x120`. Four success paths are followed, member present
   (`0x1ed27bc`) or absent (`0x1ed2579`) by removals present or absent. Each then runs
   `0x1ed2892..0x1ed2a38`, the depth restore, end_map `0x1d77b70` and `0x1ed2136..0x1ed218d`. With `r14`
   as the output (set at `0x1ed1191`, returned in `rax`), output `+0xd8..+0x120` is:
   - present: `rsp+0x3b8..+0x400`, the saved member;
   - absent: `{0, 8, 0}`, the four words at `0x6422a30..0x6422a48`, and the two words returned by
     `0x29af3c0` at `0x1ed2580`, stored where the lookup reads its hash keys.

   The other fields come from `rsp+0xd8` (`+0x0`), `rsp+0x180` (`+0x48`), `rsp+0x130` (`+0x90`) and the
   removals slot (`+0x120`). None of them uses the member's words.

Together these show that the decoded `address_to_nonce_set` lands at AgentTracker `+0xd8`. That is the
map that `0x3be7e80` probes and grows for the five callers, at exchange `+0x3af0` (layout A) or `+0x4660`
(layout B). Those are the offsets the exchange serializers use for `agent_tracker`.

Controls (in `facts.json`): six one-byte patches each break one claim. They patch the caller offset
`+0x3af0` to `+0x3af8`, the lookup key offset `+0x110` to `+0x128`, the serializer field pointer
`+0xd8` to `+0x90`, the layout-B tracker `+0x4660` to `+0x4668`, the member save `rsp+0x3b8` to
`rsp+0x3b0`, and the final copy `rsp+0x318` to `rsp+0x3d0`.

## Results and limitations

- Static and path-sensitive. Decoding the paths linearly assumes the stated branch outcomes, that `r14`
  still holds the output when the finalization starts, and that nothing writes `rsp+0x3b8..+0x400`
  between the save and the finalization. A disassembly search finds these other writers: the entry niche
  at `0x1ed1296`, the sequence-form save at `0x1ed1bec..0x1ed1c30` and an unwind-path copy at
  `0x1ed3af3`.
- The exchange-level placement is inferred from type identity with the serializers, not traced.
  `0x1d7f620` stores the tracker at `rsp+0x2de0` and copies it to `rsp+0x3fd0`. This packet does not
  follow it to the exchange output.
- The sequence form (`0x1ed2a5b`) and the RandomState source behind `0x29af3c0` are not followed.
- No component gate is requested. All four `l1-shared` gates stay false.

Next question: follow the AgentTracker value from `0x1d81d5f` (`rsp+0x2de0`, then `rsp+0x3fd0`) through
the exchange deserializer `0x1d7f620` to the exchange output at `+0x3af0`.
