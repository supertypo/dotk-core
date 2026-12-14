use serde::Serialize;

use super::params::Params;

/// How long before `cutoff_daa` a builder stops building a `split` on the old registry, so that
/// every honest registration can still activate before the cutoff.
pub const SPLIT_STOP_DAA: u64 = 18_000;

/// How long before `cutoff_daa` a builder or a service stops building or serving any transaction
/// on the old registry, so that one that waits ten minutes on a wallet prompt still lands before
/// the cutoff.
pub const OLD_STOP_DAA: u64 = 6_000;

/// Where the chain is in the migration's timeline, by what a builder builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Phase {
    /// A builder builds a `split` on the old registry.
    pub split_open: bool,
    /// A builder builds a transaction on the old registry.
    pub old_open: bool,
    /// The chain is past `open_daa`.
    pub opened: bool,
}

pub fn phase(p: &Params, virtual_daa: u64) -> Phase {
    Phase {
        split_open: virtual_daa.saturating_add(SPLIT_STOP_DAA) < p.cutoff_daa,
        old_open: virtual_daa.saturating_add(OLD_STOP_DAA) < p.cutoff_daa,
        opened: virtual_daa >= p.open_daa,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::params::tests::sane;

    #[test]
    fn each_stop_closes_at_its_distance_before_the_cutoff() {
        let p = Params { cutoff_daa: 100_000, open_daa: 200_000, ..sane() };
        let at = |daa| phase(&p, daa);
        assert!(at(100_000 - SPLIT_STOP_DAA - 1).split_open);
        assert!(!at(100_000 - SPLIT_STOP_DAA).split_open);
        assert!(at(100_000 - OLD_STOP_DAA - 1).old_open);
        assert!(!at(100_000 - OLD_STOP_DAA).old_open);
        assert!(!at(199_999).opened);
        assert!(at(200_000).opened);
        assert!(!phase(&Params { cutoff_daa: 1, ..sane() }, u64::MAX).old_open);
    }
}
