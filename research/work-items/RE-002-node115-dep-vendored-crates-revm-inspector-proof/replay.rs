#![forbid(unsafe_code)]
// Minimal logical test doubles. No ABI or node layout assumptions.
trait InterpreterTypes: ActionSource {}
impl InterpreterTypes for Code {}
struct Interpreter<T> {
    bytecode: T,
}
trait ActionSource {
    fn action(&self) -> Option<Action>;
}
struct Action(bool);
impl Action {
    fn is_return(&self) -> bool {
        self.0
    }
}
struct Code(Option<bool>);
impl ActionSource for Code {
    fn action(&self) -> Option<Action> {
        self.0.map(Action)
    }
}
trait Host {}
trait JournalExt {
    fn logs(&self) -> &[String];
}
trait ContextTr {
    type Journal: JournalExt;
    fn journal_mut(&mut self) -> &mut Self::Journal;
}
struct Context(Vec<String>);
impl Host for Context {}
impl JournalExt for Context {
    fn logs(&self) -> &[String] {
        &self.0
    }
}
impl ContextTr for Context {
    type Journal = Self;
    fn journal_mut(&mut self) -> &mut Self {
        self
    }
}
trait Inspector<C, T> {
    fn log_full(&mut self, _: &mut Interpreter<T>, _: &mut C, log: String);
}
impl Inspector<Context, Code> for Vec<String> {
    fn log_full(&mut self, _: &mut Interpreter<Code>, _: &mut Context, log: String) {
        self.push(log);
    }
}
include!("inspect_log.rs");

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for action in [None, Some(false), Some(true)] {
        for n in 0..=2 {
            let mut ctx = Context((0..n).map(|i| i.to_string()).collect());
            let mut seen = Vec::new();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                inspect_log(
                    &mut Interpreter {
                        bytecode: Code(action),
                    },
                    &mut ctx,
                    &mut seen,
                );
            }));
            let active = action != Some(true);
            assert_eq!(result.is_err(), active && n == 0);
            assert_eq!(
                seen,
                if active && n > 0 {
                    vec![(n - 1).to_string()]
                } else {
                    vec![]
                }
            );
            println!(
                "action={action:?} len={n} panic={} seen={seen:?}",
                result.is_err()
            );
        }
    }
}
