use field::decode_result;
use std::cell::RefCell;

struct Resource<'a>(&'a RefCell<String>, char);
impl Drop for Resource<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(self.1);
    }
}

fn main() {
    for mask in 0..8 {
        let events = RefCell::new(String::new());
        let captured = if mask & 1 == 0 {
            Ok(Resource(&events, 'C'))
        } else {
            Err(Resource(&events, 'P'))
        };
        let attempt = |name, bit| {
            events.borrow_mut().push(name);
            if mask & bit == 0 {
                Ok(name)
            } else {
                Err(Resource(&events, 'D'))
            }
        };
        let out = decode_result(
            captured,
            |_| attempt('S', 2),
            |_| attempt('E', 4),
            |msg| {
                events.borrow_mut().push_str(msg);
                Resource(&events, 'M')
            },
        );
        let result = match &out {
            Ok(c) => *c,
            Err(e) => e.1,
        };
        println!("{mask} {} => {result}", events.borrow());
    }
}
