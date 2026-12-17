mod cli;
use clap::{App, AppSettings, ErrorKind};
use cli::{CliAction, CliError, Subcommand};

fn main() {
    assert_eq!(AppSettings::NeedsSubcommandHelp as u8, 35);
    assert_eq!(AppSettings::DisableHelpSubcommand as u8, 15);
    let mut root = App::new("hl-node");
    let names: Vec<_> = include_str!("names").lines().collect();
    assert_eq!(names.len(), 14);
    let mut cases = vec![
        vec!["help"],
        vec!["help", "absent"],
        vec!["help", "absent", "x"],
        vec!["help", "help"],
        vec!["help", "help", "x"],
        vec!["help", "--help"],
    ];
    for name in names {
        assert_eq!(Subcommand::parse(name).unwrap().as_str(), name);
        root = root.subcommand(App::new(name));
        cases.push(vec!["help", name]);
        cases.push(vec!["help", name, "x"]);
    }
    let mut gaps = 0;
    for args in cases {
        let err = root
            .clone()
            .get_matches_from_safe(["hl-node"].into_iter().chain(args.iter().copied()))
            .unwrap_err();
        let expected = match &args[1..] {
            [] => "root",
            ["help"] => "synthetic",
            [a, ..] if Subcommand::parse(a).is_none() && *a != "help" => a,
            [_, b] => b,
            [a] => a,
            _ => unreachable!(),
        };
        if ["root", "synthetic"].contains(&expected) || Subcommand::parse(expected).is_some() {
            assert_eq!(err.kind, ErrorKind::HelpDisplayed);
            if expected == "synthetic" {
                assert!(
                    err.message
                        .contains("The subcommand whose help message to display")
                );
            } else if expected != "root" {
                assert!(err.message.contains(&format!("hl-node {expected}")));
            }
        } else {
            assert_eq!(err.kind, ErrorKind::UnrecognizedSubcommand);
            assert!(err.message.contains(&format!("'{expected}'")));
        }
        let actual = match cli::parse_args(args.clone()) {
            Ok(CliAction::Help) => "root".to_owned(),
            Ok(CliAction::CommandHelp(c)) => c.as_str().to_owned(),
            Err(CliError::UnknownSubcommand(s)) => s,
            x => panic!("{x:?}"),
        };
        println!("{args:?} {:?} expected={expected} cli={actual}", err.kind);
        if actual != expected {
            assert_eq!(args[1], "help");
            assert_eq!(actual, "help");
            gaps += 1;
        }
    }
    println!("34 cases, {gaps} differences");
}
