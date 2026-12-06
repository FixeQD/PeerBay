mod config;
mod consent;
mod errors;
mod mdns;
mod registry;
mod udp;

pub use config::DiscoveryConfig;
pub use consent::DiscoveryConsent;
pub use errors::DiscoveryError;
pub use mdns::{MdnsAdvertisement, MdnsConfig, MdnsService};
pub use registry::{DiscoveredPeer, DiscoveryAddress, DiscoveryRegistry};
pub use udp::{DiscoveryBeacon, DiscoveryService};
