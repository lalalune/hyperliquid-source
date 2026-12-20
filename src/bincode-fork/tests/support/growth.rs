//! Replay #115 growth requests. Refusal is recoverable by default. With
//! node115-writers, isolate each refused row in its own copy of this test.
use bincode_fork::{Configuration, EncodeError, EncoderImpl, VecWriter, Writer};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;

struct Trace {
    requests: std::vec::IntoIter<usize>,
    previous: usize,
    matched: bool,
    refuse: bool,
    bytes: Vec<u8>,
    capacity: usize,
    at_prefix: bool,
}

thread_local! {
    static TRACE: RefCell<Option<Trace>> = const { RefCell::new(None) };
}

// GlobalAlloc must not unwind or allocate. Consume a pre-parsed trace on this
// thread only. If any request or the committed prefix differs, let growth
// succeed so the test *fails* instead of accepting an unrelated abort.
fn refuse(old: usize, size: usize, align: usize) -> bool {
    TRACE
        .try_with(|cell| {
            let Ok(mut slot) = cell.try_borrow_mut() else {
                return false;
            };
            let Some(t) = slot.as_mut() else { return false };
            t.matched &= t.requests.next() == Some(size) && align == 1 && old == t.previous;
            t.previous = size;
            let deny =
                t.refuse && t.matched && t.requests.len() == 0 && t.at_prefix && t.capacity == old;
            if deny {
                t.refuse = false;
            }
            deny
        })
        .unwrap_or(false)
}

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if refuse(0, layout.size(), layout.align()) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // For Vec<u8> the old layout's size is the capacity before growth.
        if refuse(layout.size(), size, layout.align()) {
            return std::ptr::null_mut();
        }
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

pub struct Observed(VecWriter);

impl Writer for Observed {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        // A failed allocation never returns in node mode. Inspect initialized
        // bytes here, without dereferencing raw allocator pointers.
        TRACE.with_borrow_mut(|slot| {
            let t = slot.as_mut().unwrap();
            t.at_prefix = self.0.as_slice() == t.bytes;
        });
        let result = self.0.write(bytes);
        TRACE.with_borrow_mut(|slot| slot.as_mut().unwrap().at_prefix = false);
        result
    }
}

const CHILD: &str = "BINCODE_FORK_REFUSED_ROW";

pub struct Row<'a> {
    pub fields: Vec<&'a str>,
    index: usize,
    child: bool,
}

pub fn disable_child_core_dumps() {
    #[cfg(target_os = "linux")]
    {
        // Disable core dumps only in the disposable process, including on
        // systems where a piped core handler ignores RLIMIT_CORE.
        unsafe extern "C" {
            fn prctl(option: i32, ...) -> i32;
        }
        const PR_SET_DUMPABLE: i32 = 4;
        // SAFETY: this operation takes one integer flag and no pointers.
        assert_eq!(
            unsafe { prctl(PR_SET_DUMPABLE, 0usize, 0usize, 0usize, 0usize) },
            0
        );
    }
}

pub fn rows<'a>(lines: impl Iterator<Item = &'a str>) -> impl Iterator<Item = Row<'a>> {
    let child = std::env::var(CHILD)
        .ok()
        .map(|s| s.parse::<usize>().unwrap());
    if child.is_some() {
        disable_child_core_dumps();
    }
    lines.enumerate().filter_map(move |(index, line)| {
        if child.is_some_and(|i| i != index) {
            return None;
        }
        Some(Row {
            fields: line.split('\t').collect(),
            index,
            child: child.is_some(),
        })
    })
}

impl Row<'_> {
    // Each fixture binary has one entry point. Only the indexed child can
    // inject a refusal when its writer uses infallible Vec growth.
    fn expect_abort(&self, size: usize) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .env(CHILD, self.index.to_string())
            .arg("--test-threads=1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(
                output.status.signal(),
                Some(6),
                "{:?}: {output:?}",
                self.fields
            );
        }
        assert!(!output.status.success(), "{:?}", self.fields);
        assert_eq!(
            stderr.lines().next().unwrap_or_default(),
            format!("memory allocation of {size} bytes failed"),
            "{:?}",
            self.fields
        );
    }

    /// encode_to_vec allocates its exact buffer before entering VecWriter::write.
    /// This constructor is infallible in both modes, including the default one.
    pub fn refuse_initial(
        &self,
        size: usize,
        encode: impl FnOnce() -> Result<Vec<u8>, EncodeError>,
    ) {
        if !self.child {
            return self.expect_abort(size);
        }
        TRACE.replace(Some(Trace {
            requests: vec![size].into_iter(),
            previous: 0,
            matched: true,
            refuse: true,
            bytes: Vec::new(),
            capacity: 0,
            at_prefix: true,
        }));
        let result = encode();
        TRACE.take();
        panic!("initial allocation returned {:?}", result.map(|v| v.len()));
    }

    pub fn encode(
        &self,
        prefill: usize,
        free: usize,
        refuse_column: usize,
        config: Configuration,
        encode: impl FnOnce(&mut EncoderImpl<Observed>) -> Result<(), EncodeError>,
    ) {
        let f = &self.fields;
        let refused: usize = f[refuse_column].parse().unwrap();
        assert_eq!(
            f[refuse_column + 1],
            if refused == 0 { "ok" } else { "refused" },
            "{f:?}"
        );
        let [cap, len, hex, sizes] = &f[f.len() - 4..] else {
            unreachable!()
        };
        let requests: Vec<usize> = if *sizes == "-" {
            Vec::new()
        } else {
            sizes.split(',').map(|s| s.parse().unwrap()).collect()
        };
        if refused != 0 {
            assert_eq!(refused, requests.len(), "{f:?}");
            if cfg!(feature = "node115-writers") && !self.child {
                return self.expect_abort(*requests.last().unwrap());
            }
        }
        let hex = if *hex == "-" { "" } else { *hex };
        assert!(hex.len().is_multiple_of(2));
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(bytes.len(), len.parse::<usize>().unwrap(), "{f:?}");
        let mut writer = VecWriter::with_capacity(prefill + free);
        let fill: Vec<u8> = (0..prefill).map(|i| 0xa0 + i as u8).collect();
        writer.write(&fill).unwrap();
        let mut enc = EncoderImpl::new(Observed(writer), config);
        TRACE.replace(Some(Trace {
            requests: requests.into_iter(),
            previous: prefill + free,
            matched: true,
            refuse: refused != 0,
            bytes,
            capacity: cap.parse().unwrap(),
            at_prefix: false,
        }));
        let result = encode(&mut enc);
        let t = TRACE.take().unwrap();
        assert!(!self.child, "refused write returned {result:?} for {f:?}");
        if refused != 0 {
            assert_eq!(
                result,
                Err(EncodeError::Other("allocation failed")),
                "{f:?}"
            );
        } else {
            assert_eq!(result, Ok(()), "{f:?}");
        }
        assert!(
            t.matched && t.requests.len() == 0 && !t.refuse,
            "growth {f:?}"
        );
        let out = enc.into_writer().0.into_inner();
        assert_eq!(out, t.bytes, "bytes and length {f:?}");
        assert_eq!(out.capacity(), t.capacity, "capacity {f:?}");
    }
}
