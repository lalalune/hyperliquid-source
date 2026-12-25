use node115_signed_action_four_field::delayed_json::{MapError, MapFields};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = MapFields::default();
        let mut trace = Vec::new();
        let mut result = String::new();
        for key in line.split_whitespace() {
            let visit = fields.visit(key.as_bytes(), |field| {
                trace.push(field.map_or(6, |f| f as usize).to_string());
                Ok::<_, ()>(())
            });
            if let Err(MapError::Duplicate(f)) = visit {
                result = format!("D{}", f as usize);
                break;
            }
        }
        if result.is_empty() {
            result = fields
                .finish()
                .map_or_else(|f| format!("M{}", f as usize), |_| "ok".into());
        }
        println!("{}:{}", trace.join(""), result);
    }
}
