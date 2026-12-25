use base::*;
fn main() {
    alloc_dep::touch();
    let a = CritMsgIgnores(Vec::new());
    let b = BugAlertAcks(Vec::new());
    println!("{:?} {:?}", ignores_rmp(&a).map(|v| v.len()).ok(), acks_rmp(&b).map(|v| v.len()).ok());
    println!("{:?} {:?}", ignores_json(&a).ok(), acks_json(&b).ok());
}
