// MIT. RE-002 #11388. Remaining obligations after each call unwinds.
#[derive(Clone, Copy)]
enum Site {
    Lookup,
    Poll,
    ReleaseChild,
    ReleaseTables,
}

fn cleanup(site: Site, child_state: u8) -> Vec<&'static str> {
    let mut actions = Vec::new();
    if matches!(site, Site::Poll) && child_state == 3 {
        actions.push("child");
    }
    if matches!(site, Site::Poll | Site::ReleaseChild) {
        actions.push("tables");
    }
    actions.extend(["write2", "outer"]);
    actions
}

fn main() {
    for site in [Site::Lookup, Site::Poll, Site::ReleaseChild, Site::ReleaseTables] {
        for state in 0..=u8::MAX {
            println!("{}", cleanup(site, state).join(" "));
        }
    }
}
