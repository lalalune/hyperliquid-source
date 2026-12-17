use node115_owned_db_open::unwind::OpenFailure::*;

fn main() {
    for (site, cause) in [
        (0x452470c, HomeGuard),
        (0x4524943, MissingBlockOptions),
        (0x45249e7, MissingCache),
        (0x4524958, CacheAllocation),
        (0x4524976, MissingOptions),
        (0x4524882, OpenCall),
        (0x45249b4, Unwrap { error_capacity: 0 }),
        (0x45249b4, Unwrap { error_capacity: 1 }),
        (
            0x45249b4,
            Unwrap {
                error_capacity: u64::MAX,
            },
        ),
        (0x45248dd, PublishedOptionsDrop),
        (0x45248f2, PublishedCacheDrop),
    ] {
        print!("{site:x} {cause:?} |");
        cause.cleanup(|step| print!(" {step:?}"));
        println!();
    }
}
