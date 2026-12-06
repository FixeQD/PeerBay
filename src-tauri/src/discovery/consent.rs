//! Explicit user approval required before discovery exposes device metadata.

/// Proof that the user approved local discovery announcements
/// Denial is the default: callers must opt in with [`DiscoveryConsent::granted`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryConsent {
    granted: bool,
}

impl DiscoveryConsent {
    pub const fn granted() -> Self {
        Self { granted: true }
    }

    pub const fn is_granted(self) -> bool {
        self.granted
    }
}

impl Default for DiscoveryConsent {
    fn default() -> Self {
        Self { granted: false }
    }
}
