//! The migrated registry: a gap that carries the migration list's root and position, a deed that
//! is always ACTIVE, and a salted commit that registers a name in two transactions.

pub mod commit;
pub mod contracts;
pub mod decode;
pub mod merkle;
pub mod migration;
pub mod params;
pub mod phase;
pub mod state;

pub use contracts::{Entrypoint, GENESIS_VERSION, GenesisFile, Templates};
pub use decode::RegistryOp;
pub use merkle::Leaf;
pub use params::Params;
pub use phase::{OLD_STOP_DAA, Phase, SPLIT_STOP_DAA, phase};
pub use state::{CommitState, GapState};
