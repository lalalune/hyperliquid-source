//! RE-007 #3916 spot routing. The callees are Rust ABI boundaries.
#![allow(dead_code)]
#[repr(u64)]
enum Descriptor {
    First([u64; 3]),
    Second([u64; 3]),
    Spot,
}
type User = [u8; 20];
// The second negative niche is a layout hypothesis. Only the signed test is established.
pub enum Extras {
    Present(Payload),
    Absent,
    Other(u64),
}
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy)]
enum Kind {
    A,
    B,
    C([u8; 6]),
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Order {
    lots: Option<u64>,
    trigger: [u8; 9],
    kind: Kind,
    price: u64,
    market: usize,
    bid: bool,
    flag: bool,
    client: Option<[u8; 16]>,
}
#[repr(C)]
pub struct Payload {
    orders: Vec<Order>,
    rows: Option<Vec<[u8; 32]>>,
    rest: [u64; 6],
}
#[repr(C)]
struct Pair {
    tokens: [u64; 2],
    tail: [u64; 2],
}
#[repr(C)]
pub struct State<const GAP: usize> {
    header: [u64; 18],
    pairs: Vec<Pair>,
    body: [u8; 0x7bc - 168],
    enabled: bool,
    gap: [u8; GAP],
    restricted: [u64; 3],
}
#[repr(u16, align(16))]
pub enum Failure {
    Other(Box<u8>, [u64; 12]),
    Payload(String) = 1,
    Opaque(Box<dyn std::fmt::Debug>) = 2,
    Borrow(u8) = 0xf1,
    Last(String) = 0x1a1,
}
type Reply = Option<Result<Vec<u64>, Failure>>;
type Adjusted = (Order, u64, u64, u64);
type Plan = Result<Result<Adjusted, u8>, ()>;
#[repr(C)]
struct Special {
    order: Order,
    extra: Extras,
    base: u64,
    quote: u64,
    need: u64,
    user: User,
}
#[repr(C)]
struct Normal<'a> {
    order: Order,
    extra: Extras,
    user: &'a User,
    flag: &'a u8,
}
#[cfg(not(test))]
extern "Rust" {
    fn report(code: u32, loc: &'static std::panic::Location<'static>);
    fn restrict(set: &mut [u64; 3], user: User);
}
type Wide = State<{ 0x16e8 - 0x7bd }>;
type Short = State<{ 0xb78 - 0x7bd }>;
macro_rules! hooks {
    ($state:ty,$pre:ident,$plan:ident,$adjust:ident) => {
        #[cfg(not(test))]
        extern "Rust" {
            fn $pre(user: User, order: &Order, extra: &Extras, state: &mut $state);
            fn $plan(order: &Order, user: User, state: &mut $state) -> Plan;
            fn $adjust(state: &mut $state, input: Special) -> Reply;
        }
    };
}
hooks!(Wide, pre_w, plan_w, adjust_w);
hooks!(Short, pre_s, plan_s, adjust_s);
macro_rules! route {
    ($name:ident,$state:ty,$pre:ident,$plan:ident,$ordinary:ident,$adjust:ident,$head:ty) => {
        #[cfg(not(test))]
        extern "Rust" {

            fn $ordinary(
                state: &mut $state,
                user: User,
                single: u64,
                token: u64,
                descriptor: Descriptor,
                input: Normal,
                loc: &'static std::panic::Location<'static>,
            ) -> ($head, Reply);

        }
        #[no_mangle]
        pub fn $name(order: &Order, user: User, extra: Extras, state: &mut $state) -> Reply {
            // SAFETY: comparison-only declarations require Rust ABI callees with these contracts.
            // The test build supplies typed local fixtures and never links the node.
            unsafe {
                $pre(user, order, &extra, state);
                let route = if matches!(extra, Extras::Present(_)) {
                    $plan(order, user, state).unwrap_or(Err(0))
                } else {
                    Err(0)
                };
                let flag = match route {
                    Err(b) => b,
                    Ok((order, base, quote, need)) => {
                        let result = $adjust(
                            state,
                            Special {
                                order,
                                extra,
                                base,
                                quote,
                                need,
                                user,
                            },
                        );
                        return Some(result.unwrap_or_else(|| {
                            state.enabled = false;
                            restrict(&mut state.restricted, user);
                            report(9, std::panic::Location::caller());
                            Err(Failure::Borrow(12))
                        }));
                    }
                };
                let token = state.pairs[order.market].tokens[(!order.bid) as usize];
                $ordinary(
                    state,
                    user,
                    1,
                    token,
                    Descriptor::Spot,
                    Normal {
                        order: *order,
                        user: &user,
                        extra,
                        flag: &flag,
                    },
                    std::panic::Location::caller(),
                )
                .1
            }
        }
    };
}
route!(wide, Wide, pre_w, plan_w, ordinary_w, adjust_w, u128);
route!(short, Short, pre_s, plan_s, ordinary_s, adjust_s, u128);
route!(wide_plain, Wide, pre_w, plan_w, ordinary_wp, adjust_w, ());
route!(short_plain, Short, pre_s, plan_s, ordinary_sp, adjust_s, ());

#[cfg(test)]
include!("fixtures.rs");
