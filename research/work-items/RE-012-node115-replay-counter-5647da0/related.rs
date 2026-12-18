type Capture<'a> = (&'a Context, &'a Context, &'a &'a str);

#[repr(C)]
pub struct Snapshot(std::sync::Arc<u64>, Option<Vec<u8>>, u64);

#[repr(C)]
pub struct Live(Option<Vec<u8>>, std::sync::Arc<u64>, [u64; 16]);

macro_rules! reader {
    ($name:ident, $dispatch:ident, $output:ty, $sample:expr) => {
        #[inline(never)]
        fn $dispatch(args: Capture<'_>, mode: u32) -> $output {
            std::hint::black_box((args, mode));
            assert!(mode <= 1);
            std::hint::black_box($sample)
        }

        #[inline(never)]
        pub fn $name(ctx: &Context, label: &str) -> $output {
            let out = {
                let name = label;
                $dispatch((ctx, ctx, &name), 1)
            };
            update(ctx);
            out
        }
    };
}

pub struct Save(pub [u64; 8]);
impl Drop for Save {
    fn drop(&mut self) {}
}
reader!(visor, save_mode, Save, Save([0; 8]));
reader!(
    snapshot,
    snapshot_mode,
    Snapshot,
    Snapshot(std::sync::Arc::new(0), None, 0)
);
reader!(
    live,
    live_mode,
    Live,
    Live(None, std::sync::Arc::new(0), [0; 16])
);

#[inline(never)]
fn chain_mode(args: Capture<'_>, mode: u32) -> u8 {
    std::hint::black_box((args, mode));
    assert!(mode <= 1);
    std::hint::black_box(0)
}

#[inline(never)]
pub fn chain(ctx: &Context) -> u8 {
    let out = {
        let name = "chain";
        chain_mode((ctx, ctx, &name), 1)
    };
    update(ctx);
    out
}

pub fn retain_readers() {
    retain();
    for address in [
        visor as *const (),
        snapshot as *const (),
        live as *const (),
        chain as *const (),
        save_mode as *const (),
        snapshot_mode as *const (),
        live_mode as *const (),
        chain_mode as *const (),
    ] {
        std::hint::black_box(address);
    }
}
