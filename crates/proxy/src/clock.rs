use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use agent_guard_core::Clock;

/// Production wall-clock implementation of `agent_guard_core::Clock`.
///
/// Enforces monotonically non-decreasing nanosecond timestamps across NTP adjustments
/// and concurrent callers via a `SeqCst` compare-and-swap loop.
#[derive(Debug, Default)]
pub struct SystemClock {
    last_ns: AtomicI64,
}

impl SystemClock {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_ns: AtomicI64::new(0),
        }
    }
}

impl Clock for SystemClock {
    fn now_ns(&self) -> i64 {
        let sample = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
        let mut prev = self.last_ns.load(Ordering::SeqCst);
        loop {
            let next = sample.max(prev);
            match self
                .last_ns
                .compare_exchange_weak(prev, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};

    use agent_guard_core::Clock;

    use super::SystemClock;

    #[test]
    fn system_clock_clamps_backward_step_monotonically() {
        let clock = SystemClock {
            last_ns: AtomicI64::new(i64::MAX - 1),
        };
        let ts = clock.now_ns();
        assert_eq!(ts, i64::MAX - 1);
        assert_eq!(clock.last_ns.load(Ordering::SeqCst), i64::MAX - 1);
    }

    #[test]
    fn system_clock_is_monotonic_across_threads() -> Result<(), Box<dyn std::error::Error>> {
        let clock = Arc::new(SystemClock::new());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = Arc::clone(&clock);
            handles.push(std::thread::spawn(move || {
                let mut prev = 0i64;
                for _ in 0..200 {
                    let cur = c.now_ns();
                    assert!(cur >= prev, "clock regressed from {prev} to {cur}");
                    prev = cur;
                }
            }));
        }
        for handle in handles {
            handle
                .join()
                .map_err(|_| "thread panicked during clock test")?;
        }
        Ok(())
    }
}
