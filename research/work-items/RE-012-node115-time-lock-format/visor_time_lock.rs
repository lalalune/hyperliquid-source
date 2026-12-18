use base::lu::Short;
struct Options {
    context: Option<&'static str>,
    fields: [u8; 6],
}

extern "Rust" {
    #[track_caller]
    fn warn(opts: Options, msg: std::fmt::Arguments);
}

#[inline(never)]
pub fn collect(paths: Vec<String>, suffix: &str) -> Vec<u64> {
    keep(paths.into_iter().filter_map(|path| {
        let name = base::fu::file_name(&path);
        let index = name.strip_suffix(suffix)?.parse::<u64>();
        if let Err(ref err) = index {
            unsafe {
                warn(
                    Options {
                        context: None,
                        fields: [0; 6],
                    },
                    format_args!("{}", Short(format_args!("skipping bad file {path}: {err}"))),
                )
            }
        }
        index.ok()
    }))
}

#[inline(always)]
fn keep<I: Iterator<Item = u64>>(it: I) -> Vec<u64> {
    std::hint::black_box(Vec::<u64>::from_iter::<I> as fn(I) -> Vec<u64>)(it)
}
