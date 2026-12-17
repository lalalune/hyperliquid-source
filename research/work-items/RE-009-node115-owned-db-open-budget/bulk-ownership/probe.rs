use node115_owned_db_open::{
    family::{FamilyDescriptor, PreparedFamilies},
    resources::RetainedOptions,
};
use std::io::{self, BufRead};
struct Handle(usize);
impl Drop for Handle {
    fn drop(&mut self) {
        print!(" d{}", self.0);
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mode = fields.next().unwrap();
        let opts = || RetainedOptions::<(), ()> {
            environment: None,
            primary_cache: None,
            block: None,
        };
        let descriptors = fields
            .enumerate()
            .map(|(i, name)| FamilyDescriptor {
                retained: opts(),
                native: i + 2,
                name: if name == "-" {
                    String::new()
                } else {
                    name.into()
                },
            })
            .collect();
        let prepared = PreparedFamilies::prepare(&opts(), descriptors, || Some(1));
        let db = match mode {
            "null" => Ok(0),
            "err" => Err(()),
            _ => Ok(42),
        };
        let result = prepared.open_with_families(
            b"path",
            || db,
            |_, _, _, out| {
                for (i, h) in out.iter_mut().enumerate() {
                    *h = i + 11;
                }
                if mode == "missing" {
                    out[0] = 0;
                }
                db
            },
            |opt| print!(" o{opt}"),
            |word| {
                print!(" w{word}");
                Handle(word)
            },
        );
        if let Ok(opened) = result {
            print!(" ok");
            for (k, h) in &opened.families {
                print!(" {k}={}", h.0);
            }
        }
        println!();
    }
}
