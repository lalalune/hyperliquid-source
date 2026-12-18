use base::lu::Short;
#[derive(Default)]
struct Options {
    context: Option<&'static str>,
    b0: bool, b1: bool, b2: bool, b3: bool, b4: bool, b5: bool,
}

extern "Rust" {
    #[track_caller]
    fn warn(opts: Options, msg: std::fmt::Arguments);
}

#[inline(never)]
pub fn collect(paths: Vec<String>, suffix: &str) -> Vec<u64> {
    keep(paths.into_iter().filter_map(|path| {
        let name = base::fu::file_name(&path);
        name.strip_suffix(suffix)?
            .parse::<u64>()
            .inspect_err(|err| unsafe {
                warn(
                    Options::default(),
                    format_args!("{}", Short(format_args!("skipping bad file {path}: {err}"))),
                )
            })
            .ok()
    }))
}

#[inline(always)]
fn keep<I: Iterator<Item = u64>>(it: I) -> Vec<u64> {
    std::hint::black_box(Vec::<u64>::from_iter::<I> as fn(I) -> Vec<u64>)(it)
}
