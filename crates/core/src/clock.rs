use std::sync::atomic::{AtomicI64, Ordering};

/// Deterministic clock abstraction injected into policy evaluation and replay.
pub trait Clock: Send + Sync {
    /// Returns the current deterministic UTC timestamp in nanoseconds.
    fn now_ns(&self) -> i64;
}

/// Thread-safe deterministic clock for tests, stateful rules, and trace replay.
#[derive(Debug)]
pub struct FixedClock {
    now_ns: AtomicI64,
}

impl FixedClock {
    /// Creates a new `FixedClock` initialized at `initial_ns` nanoseconds.
    #[must_use]
    pub const fn new(initial_ns: i64) -> Self {
        Self {
            now_ns: AtomicI64::new(initial_ns),
        }
    }

    /// Sets the clock to an exact timestamp in nanoseconds.
    pub fn set_ns(&self, timestamp_ns: i64) {
        self.now_ns.store(timestamp_ns, Ordering::SeqCst);
    }

    /// Advances the clock by `delta_ns` (saturating on overflow) and returns the new timestamp.
    pub fn advance_ns(&self, delta_ns: i64) -> i64 {
        let mut current = self.now_ns.load(Ordering::SeqCst);
        loop {
            let next = current.saturating_add(delta_ns);
            match self
                .now_ns
                .compare_exchange(current, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }
}

impl Clock for FixedClock {
    fn now_ns(&self) -> i64 {
        self.now_ns.load(Ordering::SeqCst)
    }
}
