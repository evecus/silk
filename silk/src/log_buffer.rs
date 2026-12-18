//! In-memory ring buffer of formatted log lines for the API panel.
//!
//! Hooks into `tracing_subscriber::fmt` through a custom [`io::Write`]
//! writer: the fmt layer formats each event into a line and hands it here.
//! Lines get a monotonic id so the panel can pull increments
//! (`GET /api/logs?after=<id>`). Console output is preserved — every write
//! is also tee'd to stdout.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};

/// How many lines the panel can look back on.
const CAPACITY: usize = 500;

/// Shared ring buffer. Cheap to clone (`Arc` everywhere).
#[derive(Clone)]
pub struct LogBuffer {
    inner: Arc<Mutex<Ring>>,
}

struct Ring {
    next_id: u64,
    lines: VecDeque<(u64, String)>,
}

impl LogBuffer {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Ring { next_id: 1, lines: VecDeque::new() })),
        }
    }

    pub(crate) fn push(&self, line: &str) {
        let mut ring = self.inner.lock().unwrap();
        let id = ring.next_id;
        ring.next_id += 1;
        if ring.lines.len() >= CAPACITY {
            ring.lines.pop_front();
        }
        ring.lines.push_back((id, line.to_string()));
    }

    /// All lines with `id > after`, in order. The caller echoes the last
    /// id back as the next `after`.
    pub fn after(&self, after: u64) -> Vec<(u64, String)> {
        self.inner
            .lock()
            .unwrap()
            .lines
            .iter()
            .filter(|(id, _)| *id > after)
            .cloned()
            .collect()
    }
}

/// `MakeWriter` target for `tracing_subscriber::fmt().with_writer(..)`.
/// The fmt layer creates a fresh writer per event, so no partial-line state
/// lives here — every event arrives as complete line(s).
pub struct LogWriter {
    pub buf: Arc<LogBuffer>,
}

impl io::Write for LogWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let s = String::from_utf8_lossy(data);
        for line in s.lines() {
            if !line.trim().is_empty() {
                self.buf.push(line);
            }
        }
        // Keep console logging intact.
        let _ = io::stdout().write_all(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_keeps_last_capacity_and_ids_monotonic() {
        let buf = LogBuffer::new();
        for i in 0..600 {
            buf.push(&format!("line {i}"));
        }
        // after=0 returns the newest 500 with increasing ids.
        let lines = buf.after(0);
        assert_eq!(lines.len(), CAPACITY);
        assert_eq!(lines[0].1, "line 100");
        assert_eq!(lines[499].1, "line 599");
        assert!(lines.windows(2).all(|w| w[0].0 < w[1].0));
        // Incremental pull from the last id returns nothing new.
        let last = lines[499].0;
        assert!(buf.after(last).is_empty());
        buf.push("newer");
        let tail = buf.after(last);
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].1, "newer");
        assert!(tail[0].0 > last);
    }
}
