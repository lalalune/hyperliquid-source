//! RE-002 (11389), MIT: drop glue of revm 41.0.0 CallOutcome and FrameResult.
use revm::handler::FrameResult;
use revm::interpreter::{CallOutcome, CreateOutcome, Gas, InstructionResult, InterpreterResult};
use revm::primitives::{Bytes, Log};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn result(n: usize) -> InterpreterResult {
    InterpreterResult::new(InstructionResult::Stop, Bytes::from(vec![0u8; n]), Gas::new(n as u64))
}

mod g {
    use super::*;
    #[inline(never)]
    pub fn call(n: usize) -> CallOutcome {
        let mut o = CallOutcome::new(result(n), 0..n);
        for i in 0..n {
            o.precompile_call_logs.push(Log::new_unchecked(Default::default(), vec![Default::default(); i], Bytes::from(vec![0u8; i])));
        }
        o
    }
    #[inline(never)]
    pub fn frame(n: usize) -> FrameResult {
        if n == 7 {
            return FrameResult::Create(CreateOutcome::new(result(n), None));
        }
        FrameResult::Call(call(n))
    }
}
use g::{call, frame};

    #[inline(never)]
fn sink_a(o: CallOutcome) -> bool { let w = o.was_precompile_called; drop(std::hint::black_box(o)); w }
    #[inline(never)]
fn sink_b(v: Vec<CallOutcome>) -> usize { v.len() }
    #[inline(never)]
fn sink_c(o: Option<CallOutcome>) -> bool { o.is_some() }

fn main() {
    let n = std::env::args().count();
    for k in 0..n {
        drop(std::hint::black_box(frame(k)));
        if let FrameResult::Call(o) = std::hint::black_box(frame(k + 1)) {
            std::hint::black_box(o.was_precompile_called);
            drop(std::hint::black_box(o));
        }
        std::hint::black_box(sink_a(call(k + 2)));
        std::hint::black_box(sink_b(vec![call(k + 3)]));
        std::hint::black_box(sink_c(Some(call(k + 4))));
    }
}
