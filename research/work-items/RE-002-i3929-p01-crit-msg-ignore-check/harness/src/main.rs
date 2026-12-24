use base::*;
fn main() {
    alloc_dep::touch();
    let l = std::panic::Location::caller(); println!("{}", lock_site_name(CodeLocation { fln: l.file(), line: l.line() }));
    let a = CritMsgIgnores(Vec::new());
    let now = chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc(); println!("{}", is_ignored(&a.0, &now, &std::env::args().next().unwrap()));
    let b = BugAlertAcks(Vec::new());
    println!("{:?} {:?}", ignores_rmp(&a).map(|v| v.len()).ok(), acks_rmp(&b).map(|v| v.len()).ok());
    println!("{:?} {:?}", ignores_json(&a).ok(), acks_json(&b).ok());
}
