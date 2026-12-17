mod cli;
use clap::{App, Error, ErrorKind};
use cli::{CliAction, parse_args};
use node_runtime::NodeError;

fn main() {
    assert_eq!(std::mem::size_of::<Error>(), 56);
    assert_eq!(std::mem::offset_of!(Error, kind), 48);
    assert_eq!(ErrorKind::HelpDisplayed as u8, 15);
    assert_eq!(ErrorKind::VersionDisplayed as u8, 16);
    let mut app = App::new("hl-node").version("fixture");
    let mut cases = vec![
        vec!["--help"],
        vec!["--version"],
        vec!["help", "help"],
        vec!["help", "help", "x"],
        vec!["help", "absent"],
    ];
    for name in include_str!("names").lines() {
        app = app.subcommand(App::new(name));
        cases.push(vec!["help", name]);
        cases.push(vec!["help", name, "x"]);
    }
    assert_eq!(cases.len(), 33);
    for args in cases {
        let e = app
            .clone()
            .get_matches_from_safe(["hl-node"].into_iter().chain(args.iter().copied()))
            .unwrap_err();
        let kind = e.kind as u8;
        let route = if include_bytes!("routes")[kind as usize] == 1 {
            assert!(!e.use_stderr());
            "warn-exit0"
        } else {
            assert!(e.use_stderr());
            let text = NodeError::Cli(e.message.clone()).to_string();
            assert_eq!(text, format!("{}{}", include_str!("prefix"), e.message));
            "error-panic"
        };
        let current = match parse_args(args.clone()) {
            Ok(CliAction::Help | CliAction::CommandHelp(_)) => "help",
            Ok(CliAction::Version | CliAction::CommandVersion(_)) => "version",
            Err(_) => "cli-error",
            _ => panic!("unexpected command"),
        };
        println!("\nfixture {args:?} {:?} {kind} {route} {current}", e.kind);
    }
}
