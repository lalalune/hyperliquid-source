fn main() {
    let l = log::logger();
    let m = log::Metadata::builder().level(log::Level::Info).target("t").build();
    if l.enabled(&m) { std::process::exit(3); }
    l.log(&log::Record::builder().metadata(m).args(format_args!("x")).build());
    l.flush();
}
