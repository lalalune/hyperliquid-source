use node115_base::time::utc_now as now;
use serde::{Serialize, Serializer};

impl Serialize for Event {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (&self.0, &self.1).serialize(serializer)
    }
}

#[inline(never)]
fn write(w: &mut Writer, time: &Stamp, e: &Event) {
    if let Ok(mut text) = serde_json::to_string(e) {
        let now = *time;
        text.push('\n');
        write_record(w, &now, text.as_bytes());
    }
}

#[inline(never)]
fn write_record(w: &mut Writer, time: &Stamp, record: &[u8]) {
    use std::io::Write;
    if let Err(error) = writer(&mut w.0).write_all(record) {
        drop(error);
    }
    if w.1.tick(time) {
        if let Err(error) = writer(&mut w.0).flush() {
            drop(error);
        }
    }
}
