# RE-015 node 115: node_config.json watcher constructor 0x2c7ee90 (partial)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: constants (STATIC_CONFIG consumer census, issue 3909). Status: **partial**. The rebuild does not
match. No byte window is registered or claimed.

## Observed (records.json, recomputed by verify.py from the node)

- FDE 0x2c7ee90..0x2c7f0f5 (613 B). Not in the byte-window registry. Same for the sibling FDE 0x2c7f100 (595 B).
- It loads STATIC_CONFIG through GOT 0x64e0918 (-> 0x64f06c0), forces its Once if state +0x50 != 0, and passes field +0x18 (cham_dir)
  with Display 0x58621b0 to format_inner (GOT 0x64df6e8). The template 0x4415b4 decodes to one argument
  followed by the literal /hyperliquid_data/node_config.json.
- It calls GOT 0x64e0a10 -> 0x15027d0, the registered foundation whole-second modification time.
  The Result has tag 1 = Err, with the anyhow error at +8 and the 12-byte timestamp at +4.
- It calls 0x26a3270 directly with sret, path ptr, path len and the function's second argument. The return value is
  Result<T; anyhow::Error>, with Err = i64::MIN in word 0. T is 7 words. Its only owned allocation is word 0/1 = cap/ptr
  of a 4-byte-element vector (the unwind path deallocates cap*4).
- It forces the base build-mode LazyLock (state 0x64f01d8, cell 0x64f01c0, initializer 0x1568de0) and discards the value.
- Success stores: path at +0x00, T at +0x18, f64 5.0 at +0x50, dword 0 at +0x58, qword 0 at +0x68, timestamp at +0x70.
- The sibling 0x2c7f100 has the same sequence: a two-argument format with template 0x43ec01, the same timestamp call,
  direct loader 0x26a3cb0, a 4-word T, f64 5.0 at +0x38, dword 0 at +0x40, qword 0 at +0x50 and timestamp at +0x58.

## Inferred

- One generic watcher struct, instantiated for two config types. Its fields, in declaration order:
  path: String; value: T; interval_secs: f64; last_check: Option<DateTime<FixedOffset>>; reloads: u64; mtime: NaiveDateTime.
  The harness layout program (layout.txt, rustc 1.95.0 + chrono 0.4.38) puts these fields at exactly the node's offsets
  for both T sizes. Two alternatives were tested and their offsets do not match: Option<NaiveDateTime> (12 B, sorted after
  the u64) and Option<u64>. DateTime<Local> has the same layout as DateTime<FixedOffset> and cannot be told apart here.
- Crate placement: the GOT calls (timestamp, STATIC_CONFIG) cross crates. The direct loader call and the direct build-mode
  state access mean the function sits in the same crate as the build-mode static. In the harness that crate is the binary crate.
- 0x26a3270 is a generic read-file-then-parse loader. It calls the tilde expansion 0x1500c10 and Storage is_file
  0x1500d20, prints the template 'missing file: ' and branches on a 3-byte extension compare. It is not rebuilt here.

## Rebuild (harness/, verify.py --build)

The best source shape binds the format! result as a match scrutinee. It yields 598 B against 613 B in the node.
131 of 143 node instructions match in order, and 135 of 143 match with stack offsets masked. The positional masked-equal
count is 105 bytes. Two differences remain:
1. The path String's stack slot is 16-aligned at rsp+0x80. In the node it is at rsp+0x78 with 8 free bytes above it.
2. The landing pad that drops T on a build-mode panic is laid out inverted. The node branches out of line to the
   dealloc, and ours falls through into it.

variants.py rebuilds all 24 variant sources (variants/*.rs) and scores them. offline.log holds the raw output,
including every negative result. Binding the path with a plain let gives 580 B: same code, but the String slot is
merged with the result temporaries. Passing the String by value to an inlined generic constructor gives 584 B
(String not SROA'd). The match / if-let / closure-argument family gives 598 B.

## Lib-crate harness (run 10: harness/ncl + harness/libapp, libcrate.py)

Observed (libcrate.py --node-only, offline.log run 10):
- The sibling template 0x43ec01 decodes to arg, arg, the literal /file_mod_time_tracker/, arg, the literal .json.
- Sibling format argument 1 is STATIC_CONFIG cham_dir. Arguments 2 and 3 point at promoted &str statics:
  0x453aa0 = (dangling 0x1, len 0), i.e. the empty string, and 0x63fc0f8 = (RELATIVE -> 0x4659bf, len 12) = firewall_ips.
  Both share the same Display function 0x15ebba0.

Rebuild (libcrate.py, offline.log run 10). Watcher, loader and the build-mode static all go in one library crate (ncl),
and build_mode() is pub(crate). The static is then not exported and is accessed directly, as in the node:
- 0x2c7ee90 (match-scrutinee shape, codegen-units=1): 601/613 B, 132/143 insns in order, 136/143 with stack offsets masked
  (previous best 131 and 135). The sret return (mov rax, rbx before the epilogue) now matches. The binary-crate harness
  dropped it. Remaining: the String slot offset (rsp+0x80 vs 0x78) and the inverted T-drop landing pad (same as before).
- 0x2c7f100 (plain let shape, consts DATA_SUFFIX = "" and FIREWALL_IPS = "firewall_ips", codegen-units=1): 589/595 B,
  128/134 insns in order, 132/134 with stack offsets masked. The only differences are the frame size
  (sub/add rsp 0x68 vs 0x88) and the path String slot (rsp+0x38 vs 0x68). Every other instruction matches, including the
  Result niche test (i64::MIN+1 = Err), the out-of-line T drop call, both LazyLock force paths and the landing pads.
  The concrete T is a 4-word stand-in (an enum of VecDeque and BTreeMap). It is shaped after the node's out-of-line
  drop 0x2ca96e0, which is not rebuilt.
- With codegen-units=16 both functions regress to different register allocation (logged as a negative result).

Inferred: in the node, the path String slot is not shared with the later temporaries. In both functions the frame has
8 more bytes than ours, with no access to them in the code. This is consistent with one extra 8-byte frame object
that has no uses. Its source is unknown. No window is registered: neither function is byte-equal.

## Unknown

- The source construct that keeps the String temporary live with 8-byte alignment, and that inverts the T-drop branch.
- The concrete config type T and the meaning of the loader's unused fourth argument.
- The owning crate/component of 0x2c7ee90, 0x2c7f100 and 0x26a3270. All three are unregistered.

## Reproduce

    python3 research/work-items/RE-015-node115-node-config-watcher/verify.py --check
    python3 -m unittest tests.test_constants_node_config_watcher_115
    with cargo +1.95.0 and the offline cache: verify.py --build, then variants.py, then libcrate.py
