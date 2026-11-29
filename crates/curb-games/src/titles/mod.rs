pub mod halo_mcc;

use crate::MatchStateDetector;

/// Returns all compiled-in match-aware plugins backed by Steam API, Discord Rich Presence,
/// or Xbox Live Presence.
///
/// Games that cannot be confidently classified via these presence APIs are intentionally
/// omitted so they use Curb's non-linear Overtime Debt model.
pub fn builtin_detectors() -> Vec<Box<dyn MatchStateDetector>> {
    vec![Box::new(halo_mcc::HaloMccDetector::new())]
}
