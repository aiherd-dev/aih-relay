//! Local operator/supervisor drain. Network metadata cannot signal a process.
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Default)]
pub struct State(Mutex<Option<(u64, Instant)>>);

impl State {
    /// Call with the tunnel-registration mutex held. Repeated requests cannot
    /// extend the grace period or re-enable placements.
    pub fn begin(&self, seconds: u64) -> (u64, Instant) {
        *self.0.lock().unwrap().get_or_insert_with(|| {
            (
                crate::unix_now().saturating_add(seconds),
                Instant::now() + Duration::from_secs(seconds),
            )
        })
    }
    pub fn deadline(&self) -> Option<u64> {
        self.0.lock().unwrap().map(|(deadline, _)| deadline)
    }
    pub fn active(&self) -> bool {
        self.deadline().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn drain_is_monotonic_and_repeated_requests_cannot_extend_it() {
        let state = State::default();
        assert!(!state.active());
        let first = state.begin(10);
        assert_eq!(state.begin(300), first);
        assert_eq!(state.deadline(), Some(first.0));
    }
}
