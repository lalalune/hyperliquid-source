impl Liner {
    #[inline(never)]
    pub fn owned(&mut self, now: NaiveDateTime, mut text: String) {
        self.text(now, &mut text);
    }
}

impl Writer {
    #[inline(never)]
    pub fn bytes(&mut self, now: NaiveDateTime, data: &[u8]) {
        let rollover = self.rolled(now);
        if let Some(liner) = &mut self.liner {
            if let Some(((date, hour), path)) = rollover {
                *liner = Liner::new(path);
                self.date = date;
                self.hour = hour;
            }
            {
                let out = Line { liner, now };
                out.liner.line(&out.now, data);
            }
            self.last = now;
            if self.flushed && FLUSH.load(Ordering::Relaxed) {
                self.flush();
            }
        }
    }
}

#[inline(never)]
pub fn replace1(place: &mut Liner, path: String, paths: &[String]) {
    if let Some(other) = paths.get(1) {
        *place = Liner::new(other.clone());
    } else {
        *place = Liner::new(path);
    }
}
#[inline(never)]
pub fn replace2(place: &mut Liner, path: String, paths: &[String]) {
    if let Some(other) = paths.get(2) {
        *place = Liner::new(other.clone());
    } else {
        *place = Liner::new(path);
    }
}

pub fn retain() {
    std::hint::black_box(Writer::bytes as *const ());
}
