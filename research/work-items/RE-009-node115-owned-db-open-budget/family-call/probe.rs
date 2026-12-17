use node115_owned_db_open::{
    family::{FamilyCall, FamilyDescriptor, PreparedFamilies},
    resources::RetainedOptions,
};
use std::{
    ffi::CStr,
    io::{self, BufRead},
};
fn empty() -> RetainedOptions<(), ()> {
    RetainedOptions {
        environment: None,
        primary_cache: None,
        block: None,
    }
}
fn main() {
    type D = FamilyDescriptor<(), (), usize>;
    assert_eq!(std::mem::size_of::<D>(), 64);
    assert_eq!(std::mem::offset_of!(D, native), 32);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<usize>().unwrap());
        let n = fields.next().unwrap();
        let fail = fields.next().unwrap();
        let missing = fields.next().unwrap();
        let descriptors = (0..n)
            .map(|i| D {
                retained: empty(),
                native: 5000 + 3 * i,
                name: if i == 0 {
                    "default".into()
                } else {
                    format!("f{i}")
                },
            })
            .collect();
        let f = PreparedFamilies::prepare(&empty(), descriptors, || unreachable!());
        let result = f.call_families(|count, names, opts, handles| {
            assert_eq!(names.len(), count as usize);
            assert_eq!(opts.len(), handles.len());
            assert_eq!(names.len(), handles.len());
            print!("{count} ");
            for (i, ((name, opt), slot)) in names.iter().zip(opts).zip(handles).enumerate() {
                // SAFETY: the collector retains its terminated allocations through this callback.
                let text = unsafe { CStr::from_ptr(*name) }.to_str().unwrap();
                print!("{text}/{opt}/{slot} ");
                if i != missing {
                    *slot = 100 + i;
                }
            }
            if fail == 1 {
                Err(42)
            } else {
                Ok(99)
            }
        });
        match result {
            FamilyCall::Plain => println!("plain"),
            FamilyCall::NativeError(e) => println!("error {e}"),
            FamilyCall::MissingHandle(s) => println!("{s}"),
            FamilyCall::Collected { database, handles } => println!("{database} {handles:?}"),
        }
    }
}
