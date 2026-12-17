use std::{collections::HashMap, sync::mpsc, thread};
fn main() {
    let (tx, rx) = mpsc::sync_channel(0);
    let handle = thread::spawn(move || {
        let map = HashMap::from([(1, 2)]);
        tx.send(map).unwrap();
    });
    println!("{:?}", rx.recv().unwrap());
    handle.join().unwrap();
}
