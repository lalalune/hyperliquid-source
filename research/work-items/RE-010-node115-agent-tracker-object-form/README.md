# RE-010 #3914: the AgentTracker object form matches each field name by its bytes and puts it at the sequence position (`+0x48*i`)

- Component ID: `l1-shared` (issue #3914). This answers the next question of
  `RE-010-node115-agent-tracker-sequence-form` (the object form's other four fields and the slots its two
  missing-field arms test). It extends `RE-010-node115-nonce-map-identity`, which followed only the
  `address_to_nonce_set` member, in separate straight-line segments.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `a48b6a360`. No reference source is used. The word-level engine is
  `RE-010-node115-agent-tracker-restore-link/verify.py`, loaded by path and pinned by SHA-256 `99663a9d...`.
- Claim status: static observations of the target bytes. Paths are decoded by the shared `tools/x86_115.py`
  decoder. The census and the name-load operands use capstone. Nothing is executed.
- Scope included: the `{` arm of the AgentTracker decoder `0x1ed1180` (exact FDE `0x1ed1180..0x1ed3f0e`),
  walked from the entry through its key loop to the return. Six paths are walked: all five fields in two
  orders, the two required fields only, all five with the depth guard disabled, and each missing required
  field up to the call that builds its error. Also included: the key-length jump table, the compared name
  bytes, the presence tests, and a census of the stores to the presence and word-1 slots.
- Scope excluded: the decoder bodies; error, repeat-key, unknown-key and unwind paths (only their stores to
  the listed slots are censused); what `0x29af3c0` and the key scanner compute; a Rust implementation.

## Question

Where does the object form put the results of `0x1e363c0`, `0x1e2c090`, `0x1e30f40` and `0x1e33cd0`, saved at
`0x1ed180f`, `0x1ed1702`, `0x1ed1789` and `0x1ed189e`? Which results fill the slots that its two
missing-field arms test (`[rsp+0x10]` at `0x1ed1d85`, `[rsp]` at `0x1ed24cf`)?

## Reproduce

```sh
python3 research/work-items/RE-010-node115-agent-tracker-object-form/verify.py
```

The script checks the digest, the FDE, the memcpy slot and the key-scanner slot `0x64e08f8` (`0x5c56b60`). It
rebuilds the five names from the compared bytes, decodes the jump table and walks the six paths. On each
path it checks all 45 output words (or the error call), the five presence tests, the saved words at the map
end and the assembled record. Then it takes the census and reruns the analysis under 14 one-byte patches.
It takes about 1 s.

## Evidence

All addresses are VAs. A path states every conditional branch outcome, one per visit (the key loop visits
some branches once per key). The key-length jump `jmp rcx` (`0x1ed136b`) takes the table entry for the
stated key length. Its base, bias and bound are decoded from the analysed bytes.

1. Arm and loop. `cmp esi, 0x7b; jne 0x1ed32bd` (`0x1ed1227`) selects the object arm. The arm stores the
   MapAccess `{de, first = 1}` at `rsp+0x400`. Then it writes the niche `0x8000000000000000` into the five
   presence slots `[rsp+0x10]`, `[rsp+8]`, `[rsp+0x120]`, `[rsp]` and `[rsp+0x30]` (`0x1ed12b5..0x1ed12cb`).
   Each pass of the loop `0x1ed12d0` calls has_next_key `0x1db9350` (`rdi = rsp+0x240`, `rsi = rsp+0x400`)
   and the key scanner (`call [0x64e08f8]`, `0x1ed1332`). It then computes `len - 13` and, when that is at
   most 17, jumps through the table `0x5d0e1c`. Lengths 13, 18, 20 and 30 go to `0x1ed136d`, `0x1ed14bd`,
   `0x1ed13fd` and `0x1ed1553`. The other 14 lengths go to `0x1ed1580`, the arm that skips an unknown key.
2. Names, from the compared bytes:

   | name | arm | bytes compared |
   |---|---|---|
   | `agent_to_user` | `0x1ed136d` | key+0 and key+5 (8 bytes each) xor the movabs immediates at `0x1ed1370` and `0x1ed1381` |
   | `user_to_main_agent` | `0x1ed14bd` | key+0 vs `0x451bb0` (16), key+16 vs `0x4549a0` (2) |
   | `user_to_extra_agents` | `0x1ed13fd`, first | key+0 vs `0x453fb0` (16), key+16 vs `0x455020` (4); `je 0x1ed15fe` |
   | `address_to_nonce_set` | `0x1ed13fd`, second | key+0 vs `0x451240` (16), key+16 vs `0x4526f0` (4) |
   | `user_to_pending_agent_removals` | `0x1ed1553` | key+0 vs `0x451ba0` (16), key+14 vs `0x454610` (16) |

   The lanes after a 2- or 4-byte load are zero in each constant, as a match requires. The two 16-byte
   pieces of the 30-byte name agree where they overlap.
3. Field arms. Each arm tests its presence slot for a repeat. It skips blanks to `:`, calls its decoder
   (`rdi = rsp+0x240`, `rsi` = the deserializer) and saves the nine words:

   | name | repeat test | call | decoder | word 0 | word 1 | words 2..8 |
   |---|---|---|---|---|---|---|
   | `user_to_main_agent` | `0x1ed14fe` | `0x1ed17f0` | `0x1e363c0` | `[rsp+0x10]` (`0x1ed180f`) | `[rsp+0x28]` | `rsp+0xe8..+0x118` |
   | `user_to_extra_agents` | `0x1ed1610` | `0x1ed16e3` | `0x1e2c090` | `[rsp+8]` (`0x1ed1702`) | `[rsp+0x20]` | `rsp+0xa0..+0xd0` |
   | `agent_to_user` | `0x1ed13a8` | `0x1ed176a` | `0x1e30f40` | `[rsp]` (`0x1ed1789`) | `[rsp+0x18]` | `rsp+0x140..+0x170` |
   | `address_to_nonce_set` | `0x1ed1468` | `0x1ed1953` | `0x1e2e860` | `rsp+0x3b8`, presence `[rsp+0x120]` (`0x1ed19f2`) | `rsp+0x3c0` | `rsp+0x3c8..+0x3f8` |
   | `user_to_pending_agent_removals` | `0x1ed1670` | `0x1ed1877` | `0x1e33cd0` | `[rsp+0x30]` (`0x1ed189e`) | `[rsp+0x178]` | `rsp+0x208..+0x238` |

   The last two arms first drop the old slot (`0x1d9a6f0` on `rsp+0x3b8`, `0x1da4fa0` on `rsp+0x1f8`). The
   walks model this as clobbering the 0x48 bytes, which the save then rewrites.
4. Map end (`0x1ed1d2e`). It moves `[rsp]`, `[rsp+0x18]` to `rsp+0x130`; `[rsp+8]`, `[rsp+0x20]` to
   `rsp+0x90`; and `[rsp+0x10]` (through `rdx`) and `[rsp+0x28]` to `rsp+0xd8`. The presence tests are all
   `jne` (word 0 is not the niche):
   - `0x1ed1d85` `cmp rdx, rax`, with `rdx = [rsp+0x10]`. When absent: "missing field `user_to_main_agent`"
     (name `0x5d2e07`, length 0x12, template `0x4325c4`, `0x2e31fb0` at `0x1ed1dd4`).
   - `0x1ed223e` `cmp rcx, rax`, with `rcx = [rsp+8]`. When present, `rsp+0x90..+0xd0` is copied to
     `rsp+0x180`. When absent, `rsp+0x180` gets `{0, 8, 0}`, the four words at `0x6422a30` and the pair
     returned by `0x29af3c0` (`0x1ed2251`, `rdi = 0x6420040`).
   - `0x1ed24cf` `cmp [rsp], rax`. When absent: "missing field `agent_to_user`" (`0x5d2e2d`, 0xd,
     `0x1ed251d`).
   - `0x1ed2568` `cmp [rsp+0x120], rax`. When present, `rsp+0x3b8` is copied to `rsp+0x40`. When absent,
     the same default shape is built (`0x1ed2580`).
   - `0x1ed280a` `cmp [rsp+0x30], rax`. When present, the words go to `r13`, `rbp` (`[rsp+0x178]`), `rbx`,
     `rsp+0x1d0..+0x1e8`, `r15` and `r12`. When absent, `0, 8, 0`, the four words and the `0x29af3c0` pair
     (`0x1ed2818`) are used.
5. Assembly and return. `0x1ed2892..0x1ed29be` writes `rsp+0xd8`, `rsp+0x180`, `rsp+0x130` and `rsp+0x40`
   (9 words each) to `rsp+0x240 + 0x48*i`. memcpy copies 0x120 bytes to `rsp+0x410` (`0x1ed29db`), and the
   removals go to `rsp+0x530..+0x570`. With mode 0 the depth byte is restored (`0x1ed2067`). Then end_map
   `0x1d77b70` runs (`0x1ed2078`), and the copies 0x168 to `rsp+0x240`, 0x158 to `rsp+0x6e0` and 0x158 to
   `out+0x10` (`0x1ed217d`) follow. `out[0]` and `out[1]` come from `rbx` and `r15`, and `rax = out`.

Path results (in `facts.json`):

| path | output |
|---|---|
| all five, name-table order (91 branch visits) | all 45 words: decoder results at `+0x48*i` |
| all five, reverse order (91) | the same 45 words |
| all five, depth guard disabled (88) | the same 45 words; no depth restore |
| `agent_to_user` and `user_to_main_agent` only (48) | `+0x0`, `+0x90` decoded; `+0x48`, `+0xd8`, `+0x120` defaults (`0x1ed2251`, `0x1ed2580`, `0x1ed2818`) |
| `user_to_main_agent` missing (68) | stops at `0x1ed1dd4`: `rdx` = the niche from `0x1ed12b5`; `rdi = 0x4325c4`, name `0x5d2e07`, length 0x12 |
| `agent_to_user` missing (41) | stops at `0x1ed251d`: `[rsp]` = the niche from `0x1ed12c7`; name `0x5d2e2d`, length 0xd |

On every path, each presence test that runs reads word 0 of its own decoder's result when the field is
present (`0x1e363c0@0x1ed17f0`, `0x1e2c090@0x1ed16e3`, `0x1e30f40@0x1ed176a`, `0x1e2e860@0x1ed1953`,
`0x1e33cd0@0x1ed1877`) and the niche from `0x1ed12b5..0x1ed12cb` when it is absent. The saved words at the
map end, and the 45 words assembled at `rsp+0x410`, are checked too.

Census (capstone, whole function): 49 stores hit the nine slots `[rsp]`, `+8`, `+0x10`, `+0x18`, `+0x20`,
`+0x28`, `+0x30`, `+0x120` and `+0x178`. Five are the niche initialisation and nine are the arm saves above.
None of the other 35 can reach any of the five presence tests (direct jumps and both branch edges followed,
calls fall through).

Controls (in `facts.json`): fourteen one-byte patches each break a claim. They patch the four word-0 saves,
the map-end move of `user_to_main_agent`, two assembly reads, two default word-1 values, the first presence
branch (`jne` to `je`), the `user_to_main_agent` call target, the key-length bias, an `agent_to_user` name
byte and the address of a `user_to_main_agent` name constant.

## Results and limitations

| position | name (by bytes) | decoder | object form | sequence form |
|---|---|---|---|---|
| 0 | `user_to_main_agent` | `0x1e363c0` | `+0x0`, required (`0x1ed1d85`) | `+0x0`, required |
| 1 | `user_to_extra_agents` | `0x1e2c090` | `+0x48`, default (`0x29af3c0`) | `+0x48`, default (inline keys) |
| 2 | `agent_to_user` | `0x1e30f40` | `+0x90`, required (`0x1ed24cf`) | `+0x90`, required |
| 3 | `address_to_nonce_set` | `0x1e2e860` | `+0xd8`, default (`0x29af3c0`) | `+0xd8`, default |
| 4 | `user_to_pending_agent_removals` | `0x1e33cd0` | `+0x120`, default (`0x29af3c0`) | `+0x120`, default |

- Traced: each of the five object-form results goes from its save to `out+0x48*i`, on all four success
  paths, and the order of the keys does not matter. The slot tested at `0x1ed1d85` holds word 0 of
  `0x1e363c0` (`user_to_main_agent`). The slot tested at `0x1ed24cf` holds word 0 of `0x1e30f40`
  (`agent_to_user`). With the sequence form's decoder-to-position table, both forms now tie all five fields
  to their names by target bytes, not by name-table order.
- Assumptions: as in the engine. Callees write only through the pointers they receive, and the deserializer
  and the output do not alias the frame. has_next_key writes 0x10 bytes at `rdi` and the `first` word, and the
  scanner writes 0x18 bytes at `rdi`. A key matches its arm when its bytes equal the compared bytes (the
  compares themselves are not evaluated).
- Not shown: the repeat-key, unknown-key and error paths beyond the census; whether has_next_key can report
  a key after reporting none.
- No component gate is requested. All four `l1-shared` gates stay false.

Next question: does a JSON-restored layout-A box (`0x3c13610` from `0x2cc19ea`) reach the upgrade `0x548ce30`?
Its only caller `0x5a6bfb0` builds its A value with `0x55ea030`. Trace that value's source, or show that
the restored box takes another route to layout B.
