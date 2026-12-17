// Built alongside node115-base/src/build_mode.rs by the resume-arguments replay.
mod build_mode;

static LAZY_308: LazyLock<String> =
    LazyLock::new(|| build_mode::argument_summary(std::env::args()));
