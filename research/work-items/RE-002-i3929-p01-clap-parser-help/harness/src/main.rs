use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn exercise_clap_nofeat() {
    let app = clap::App::new("hl-node")
        .version("0.1.0")
        .author("hl")
        .about("Hyperliquid node")
        .setting(clap::AppSettings::SubcommandRequiredElseHelp)
        .setting(clap::AppSettings::VersionlessSubcommands)
        .setting(clap::AppSettings::DeriveDisplayOrder)
        .arg(
            clap::Arg::with_name("chain")
                .long("chain")
                .short("c")
                .takes_value(true)
                .default_value("Mainnet")
                .possible_values(&["Mainnet", "Testnet", "Local"])
                .env("HL_CHAIN")
                .help("chain name"),
        )
        .arg(
            clap::Arg::with_name("config")
                .long("config")
                .takes_value(true)
                .conflicts_with("chain")
                .requires("verbose")
                .validator(|s| if s.is_empty() { Err("empty".into()) } else { Ok(()) }),
        )
        .arg(clap::Arg::with_name("verbose").short("v").long("verbose").multiple(true).global(true))
        .arg(clap::Arg::with_name("input").index(1).multiple(true).min_values(1).max_values(4))
        .group(clap::ArgGroup::with_name("mode").args(&["chain", "config"]).required(false))
        .subcommand(
            clap::SubCommand::with_name("run-non-validator")
                .about("run non validator")
                .alias("rnv")
                .arg(clap::Arg::with_name("replica-cmds-style").long("replica-cmds-style").takes_value(true))
                .arg(clap::Arg::with_name("write-fills").long("write-fills"))
                .arg(clap::Arg::with_name("batch-by-block").long("batch-by-block"))
                .arg(clap::Arg::with_name("serve-eth-rpc").long("serve-eth-rpc"))
                .arg(clap::Arg::with_name("override-gossip-config").long("override-gossip-config").takes_value(true)),
        )
        .subcommand(clap::SubCommand::with_name("run-validator").about("run validator"));

    let _ = black_box(app.get_matches());
}

fn main(){exercise_clap_nofeat()}
