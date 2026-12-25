# RE-009 · base slack_alert request poll (0x15a0890), partial model

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only; the node is never executed and nothing is sent to Slack. Issue #3910 (storage part p01).
Target extent 0x15a0890..0x15a12d4 (2628 B, one FDE). No window is registered by this packet.

## Result: partial, not a match

harness/src is a Rust model of the function, built with rustc 1.95.0 on the RE-009-node115-http-client-new
harness (hyper 0.14.16 fork with that packet's hyper-fork.patch, hyper-tls 0.5.0, tokio 1.53.1, anyhow 1.0.86,
tikv-jemallocator 0.6.0, thin LTO, overflow checks), codegen-units 4. One copy of the poll is built:
2742 B against 2628 B, 515 against 493 instructions, 270 normalized diff lines (offline.log). The call
sequence, the 0x5d8-byte frame, the state-table dispatch on byte +0x120 and the inlined tokio timeout
line up; the remaining gaps are listed below. The bytes are not equal, so nothing here counts as matched.

Owner: RE-001-node115-function-owners/owners.tsv.gz gives 0x15a0890 and its caller 0x15a6680 to
component:foundation (lead, inlined-location rule). The probe models it as first-party base code.

## What the code is

Observed in #115 (objdump -d of the extent; the GOT targets are resolved through .rela.dyn):

* State 0 builds a request: http::request::Builder::uri (0x14dad50) with the literal
  https://slack.com/api/chat.postMessage, Builder::header::<&str, &String> (0x14db310) with Authorization
  and the token behind upvar 0 (a &&String), Builder::header (0x14db060) with content-type /
  application/json, a clone of the String behind upvar 1 as the body, then a call to 0x15c8150 (unregistered;
  by position and argument the hyper Client::request) on the client behind upvar 2.
* The request future is wrapped in the base lu::timeout -> timed pair (as in RE-011-i3922-permit-wait):
  std Instant::now (Timespec::now 0x5c842e0), the timeout from the base helper duration_from_seconds
  (0x15ed960, called through the GOT, registered as foundation duration from seconds), then
  tokio::time::timeout inlined: a second Instant::now, checked_add, Handle::current (0x5cf2b50),
  the time-driver check and Sleep::far_future (0x5cf1ee0) on overflow.
* Poll: the coop budget in the CONTEXT thread local, the boxed ResponseFuture through its vtable
  (call [rax+0x18], Pending tag 4) and tokio timeout poll_delay (0x5ce94c0).
* On Elapsed, anyhow::__private::format_err is called out of line (local copy 0x15b1300, an FDE twin of
  0x150d950) with a two-part template and the name and Elapsed Display (0x5ce9840) arguments. anyhow 1.0.86
  only reaches format_err through the single-literal arm of anyhow!, so the source uses inline captures:
  anyhow!("lu::timeout {name}: {e}"). The positional form expands to Error::msg(format!(..)) instead.
* After the response: elapsed time (Timespec::now, sub_timespec 0x5c84210), ? on the timeout result and on
  the inner error (anyhow From instance at 0x14cc8e0, registered only as an FDE twin), drop of the Response, the base build_mode LazyLock at 0x64f01c0
  forced through Once::call, Ok(()).

Inferred: base code of the shape harness/src/slack_alert.rs (an async fn of a &&String token, the &String
text and the &HttpClient). Names are placeholders; the outer future 0x15a6680 (two calls of this poll) is
not modelled beyond a two-call driver in main.rs.

## Source shapes that changed the bytes (numbers in offline.log)

| build | change | copies | best size | diff lines |
| --- | --- | ---: | ---: | ---: |
| variants/a-positional-from-secs, CGU 16 | Duration::from_secs_f64 and anyhow!(fmt, name, e) | 3 | 3445 | 737 |
| variants/a-positional-from-secs, CGU 4 | same | 1 | 3134 | 660 |
| variants/b-positional-helper, CGU 4 | duration_from_seconds helper (GOT call as in #115) | 1 | 2814 | 551 |
| harness/src, CGU 4 | inline captures: format_err stays out of line as in #115 | 1 | 2742 | 270 |
| harness/src, CGU 8 | same | 1 | 2742 | 270 |
| harness/src, CGU 16 | same; two copies without the inlined timeout | 3 | 2997 | 593 |
| harness/src, CGU 32 | same | 2 | 2658 | 679 |
| harness/src, OPT=2 (probe package at opt-level 2) | control | 1 | 2689 | 452 |

## Open differences

1. Cleanup pads: #115 has 7 landing pads that are 2-byte jmps into one shared poison block
   (mov rbp,rax; mov byte [rbx+0x120],2; mov rdi,rbp; call _Unwind_Resume), 2 _Unwind_Resume sites in all.
   The rebuild at codegen-units 4 duplicates that 4-instruction block into each pad (9 sites). This
   accounts for about 112 of the 114 extra bytes. The OPT=2 control merges the pads (1 site) but changes
   much else (452 lines), so opt-level 2 is not the explanation by itself. Inference: the 4-instruction
   threshold of LLVM's block-placement tail duplication at O3 lets it duplicate the block in the rebuild;
   why #115 does not duplicate it is unknown.
2. Upvar loads: #115 loads each captured reference where it is used (mov rax,[rbx]; mov r8,[rax] before
   the Authorization header); the rebuild loads all three at the start of state 0 and keeps the client
   pointer in a spill slot. An async move block in place of the async fn was worse: the poll was inlined
   into the driver (worker notes).
3. Register allocation and stack slots follow from 1 and 2.

## Reproduce

    bash research/work-items/RE-009-node115-slack-alert-poll/build.sh [variants/<dir>]
    CGU=16 bash research/work-items/RE-009-node115-slack-alert-poll/build.sh
    OPT=2 bash research/work-items/RE-009-node115-slack-alert-poll/build.sh

Needs the 1.95.0 toolchain and crates.io sources for the locked crates (fetched through
RE-002-i3929-hyper-fork-tls-tracing-log-census); output goes under TMPDIR. harness/Cargo.lock is the
RE-009-node115-http-client-new lock plus the direct anyhow 1.0.86 entry.
