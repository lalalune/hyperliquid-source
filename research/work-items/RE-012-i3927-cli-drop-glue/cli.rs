// SPDX-License-Identifier: MIT
// Compile-only model for the eleven suspension points in the CLI future.
// Opaque imports supply layout values. No node code or external services run.
use up::Ref;

enum Shared {
    A(Ref<1>),
    B(Ref<2>),
}
// Nested state-3 checks guard the shared handle and the opaque timer.
struct Timer(Shared, Unw<11, 10>);
async fn time(_a: [u64; 3]) {
    let t = unsafe { get_timer() };
    std::future::pending::<()>().await;
    black_box(&t);
}
async fn checked() {
    time([0; 3]).await
}
#[repr(C)]
struct Key(SigningKey, [u64; 4]);
struct Owner(std::ptr::NonNull<Unw<99, 99>>);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            std::ptr::drop_in_place(self.0.as_ptr());
        }
    }
}
type Opt = Option<String>;
// Group by resources kept alive when suspended. No CLI parser or poll behavior.
enum Action {
    Validator(Opt),
    NonValidator(Opt),
    Translate(String, String),
    Send(String),
    Delegate,
    Deposit,
    Withdraw,
    Print,
    Alert(String),
    Reachability(String),
    Referrers(String, String),
    Snapshots(String, String),
    Profile(String, Opt, Opt, [u64; 6]),
    Approve,
}
struct Config(Action, Opt, u8);
extern "Rust" {
    fn get_timer() -> Timer;
    fn key(o: Opt) -> Key;
    fn other() -> SigningKey;
    fn cfg() -> Config;
    fn owner() -> Owner;
    fn string() -> String;
    fn send(a: Opt) -> Leaf<1, 100>;
}
async fn cli_future() {
    let config = unsafe { cfg() };
    if black_box(false) {
        return;
    }
    let chain = config.2;
    let opt = config.1;
    let action = config.0;
    drop(Z::<60, 0>(0));
    match action {
        Action::Validator(x) => {
            let f = unsafe { send(x) };
            drop(Z::<77, 0>(0));
            f.await;
        }
        Action::NonValidator(x) => {
            let f = unsafe { send(x) };
            drop(Z::<77, 0>(0));
            f.await;
        }
        Action::Translate(a, b) => drop((a, b)),
        Action::Send(s) => {
            let k = unsafe { key(opt) };
            leaf::<2, 222>().await;
            black_box((&s, &k));
        }
        Action::Delegate => {
            let k = unsafe { key(opt) };
            leaf::<2, 222>().await;
            black_box(&k);
        }
        Action::Deposit => {
            let k = unsafe { key(opt) };
            leaf::<2, 222>().await;
            black_box(&k);
        }
        Action::Withdraw => {
            let k = unsafe { key(opt) };
            leaf::<2, 222>().await;
            black_box(&k);
        }
        Action::Print => drop(opt),
        Action::Alert(s) => {
            checked().await;
            black_box(&s);
        }
        Action::Reachability(s) => {
            let o = unsafe { owner() };
            leaf::<3, 1335>().await;
            black_box((&s, &o));
        }
        Action::Referrers(a, b) => drop((a, b)),
        Action::Snapshots(a, b) => drop((a, b)),
        Action::Profile(s, a, b, _) => {
            let k = unsafe { key(opt) };
            // These locals span two suspension points. The options only span the first.
            let extra = black_box([0u8; 28]);
            let number = black_box(0u128);
            if black_box(false) {
                let n = black_box(0u32);
                let o = unsafe { owner() };
                if black_box(false) {
                    let t = unsafe { string() };
                    leaf::<3, 1335>().await;
                    black_box((&o, &t, n));
                }
            }
            black_box(a);
            black_box(b);
            black_box((extra, number));
            leaf::<2, 222>().await;
            black_box((&s, &k));
        }
        Action::Approve => {
            let pad = black_box([0u64; 3]);
            let a = unsafe { key(opt) };
            let b = unsafe { other() };
            let c = unsafe { key(None) };
            let last = black_box([0u64; 4]);
            leaf::<2, 222>().await;
            black_box((&a, &b, &c, pad, last));
        }
    }
    black_box(chain);
}
fn glue<T>(_: fn() -> T) -> usize {
    const { assert!(std::mem::size_of::<T>() == 0x2c40) }
    pin::<T>()
}
fn main() {
    // Taking the address changes how capacity checks are optimized in landing pads.
    #[cfg(normal)]
    let optional = pin::<Opt>();
    #[cfg(fold)]
    let optional = 0;
    black_box(
        glue(cli_future)
            ^ optional
            ^ pin::<Leaf<1, 100>>()
            ^ pin::<Leaf<2, 222>>()
            ^ pin::<Leaf<3, 1335>>()
            ^ pin::<Unw<11, 10>>()
            ^ pin::<Unw<99, 99>>(),
    );
}
