use std::sync::LazyLock;

static ARGUMENTS: LazyLock<String> = LazyLock::new(argument_summary);

fn argument_summary() -> String {
    let mut text = String::new();
    for arg in std::env::args() {
        if arg.starts_with("--") {
            continue;
        }
        let arg = if arg.contains("/cham/") {
            assert!(!arg.ends_with('/'));
            match arg.rfind('/') {
                Some(slash) => {
                    let arg = arg[slash + 1..].to_owned();
                    match arg.rfind('-') {
                        Some(dash) => arg[..dash].to_owned(),
                        None => arg,
                    }
                }
                None => arg,
            }
        } else {
            arg
        };
        text = format!("{} {}", text, arg.trim());
    }
    text.trim().to_owned()
}

pub fn cached_arguments() -> &'static str {
    &ARGUMENTS
}
