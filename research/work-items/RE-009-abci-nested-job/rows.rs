use rayon::prelude::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(u16, align(16))]
pub enum Status {
    Message {
        inline_key: [u8; 20],
        descriptor: [u8; 20],
        digest: [u8; 32],
        detail: Vec<u8>,
    } = 0,
    Nested {
        detail: Vec<Status>,
    } = 0x1a1,
}
type Input = Option<Status>;
const _: () = assert!(size_of::<Input>() == 112);
type Action = [u64; 45];
type Output<'a> = row::CheckedAction<'a, Action, Status>;

const _: () = assert!(size_of::<Output>() == 144 && std::mem::offset_of!(Output, status) == 16);
unsafe extern "Rust" {
    fn check_first(ctx: &u64, action: &Action) -> Input;
    fn check_second(ctx: &u64, action: &Action) -> Input;
}
macro_rules! batch {
    ($name:ident, $check:ident) => {
        #[unsafe(no_mangle)]
        pub fn $name<'a>(ctx: &u64, actions: &'a Vec<Action>, rows: Vec<Input>) -> Vec<Output<'a>> {
            assert_eq!(actions.len(), rows.len());
            actions
                .par_iter()
                .zip(rows)
                .enumerate()
                .map(move |(index, (action, item))| {
                    Output::prepare(index, action, item, |a| unsafe { $check(ctx, a) })
                })
                .collect()
        }
    };
}
batch!(entry, check_first);
batch!(alternate, check_second);
