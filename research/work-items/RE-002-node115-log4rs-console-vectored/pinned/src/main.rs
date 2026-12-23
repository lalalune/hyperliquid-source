#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use log4rs::append::console::ConsoleAppender;
use log4rs::config::{Appender, Config, Root};
use log4rs::encode::pattern::PatternEncoder;
use log4rs::append::rolling_file::RollingFileAppender;
use log4rs::append::rolling_file::policy::compound::{CompoundPolicy, roll::fixed_window::FixedWindowRoller, trigger::size::SizeTrigger};
fn main() {
    let stdout = ConsoleAppender::builder().encoder(Box::new(PatternEncoder::new("{d} {l} {t} - {m}{n}"))).build();
    let roller = FixedWindowRoller::builder().build("/tmp/x.{}.log", 5).unwrap();
    let policy = CompoundPolicy::new(Box::new(SizeTrigger::new(1 << 20)), Box::new(roller));
    let file = RollingFileAppender::builder().encoder(Box::new(PatternEncoder::new("{d} {l} {t} - {m}{n}"))).build("/tmp/x.log", Box::new(policy)).unwrap();
    let config = Config::builder().appender(Appender::builder().build("stdout", Box::new(stdout))).appender(Appender::builder().build("file", Box::new(file))).build(Root::builder().appender("stdout").appender("file").build(log::LevelFilter::Info)).unwrap();
    log4rs::init_config(config).unwrap();
    log::info!("hello {}", std::env::args().count());
}
