use serde::{Deserialize, Serialize};

use crate::state::ZERO32;

/// A gap of a migrated registry: the open interval `(lo, hi)`, the migration root, the number of
/// leaves in the migration list and the index of the next leaf to migrate. The frontier is the one
/// gap with `next < count`. Encoding: 33 + 33 + 33 + 9 + 9 = 117 bytes, an int as an 8-byte
/// little-endian push.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GapState {
    pub lo: [u8; 32],
    pub hi: [u8; 32],
    pub root: [u8; 32],
    pub count: u64,
    pub next: u64,
}

pub const GAP_STATE_LEN: usize = 117;

/// The largest `count` or `next` that the covenant's signed 8-byte int holds.
pub const MAX_POSITION: u64 = i64::MAX as u64;

impl GapState {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(GAP_STATE_LEN);
        push32(&mut out, &self.lo);
        push32(&mut out, &self.hi);
        push32(&mut out, &self.root);
        push_int(&mut out, self.count);
        push_int(&mut out, self.next);
        debug_assert_eq!(out.len(), GAP_STATE_LEN);
        out
    }

    /// Checks every push opcode, because the bytes are untrusted.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != GAP_STATE_LEN {
            return Err(format!("gap state must be {GAP_STATE_LEN} bytes, got {}", bytes.len()));
        }
        Ok(Self {
            lo: take32(bytes, 0)?,
            hi: take32(bytes, 33)?,
            root: take32(bytes, 66)?,
            count: take_int(bytes, 99)?,
            next: take_int(bytes, 108)?,
        })
    }

    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.lo < *key && *key < self.hi
    }

    /// Whether this gap holds a leaf that is not yet migrated.
    pub fn is_frontier(&self) -> bool {
        self.next < self.count
    }

    /// Whether a public registration can split this gap, given the chain is past `open_daa`.
    pub fn is_open(&self) -> bool {
        self.root != ZERO32 && self.next == self.count
    }
}

/// The state of a registration commit. `funder` is `blake3(funderSpk)` and `registry` the
/// registry covenant id. Encoding: three 32-byte pushes, 99 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CommitState {
    pub commitment: [u8; 32],
    pub funder: [u8; 32],
    pub registry: [u8; 32],
}

pub const COMMIT_STATE_LEN: usize = 99;

impl CommitState {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(COMMIT_STATE_LEN);
        push32(&mut out, &self.commitment);
        push32(&mut out, &self.funder);
        push32(&mut out, &self.registry);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != COMMIT_STATE_LEN {
            return Err(format!("commit state must be {COMMIT_STATE_LEN} bytes, got {}", bytes.len()));
        }
        Ok(Self { commitment: take32(bytes, 0)?, funder: take32(bytes, 33)?, registry: take32(bytes, 66)? })
    }
}

fn push32(out: &mut Vec<u8>, v: &[u8; 32]) {
    out.push(0x20);
    out.extend_from_slice(v);
}

fn push_int(out: &mut Vec<u8>, v: u64) {
    out.push(0x08);
    out.extend_from_slice(&v.to_le_bytes());
}

fn take32(bytes: &[u8], at: usize) -> Result<[u8; 32], String> {
    if bytes[at] != 0x20 {
        return Err(format!("expected a 32-byte push at {at}, got opcode {:#04x}", bytes[at]));
    }
    Ok(bytes[at + 1..at + 33].try_into().expect("32 bytes"))
}

/// A negative int is a state that no entry writes.
fn take_int(bytes: &[u8], at: usize) -> Result<u64, String> {
    if bytes[at] != 0x08 {
        return Err(format!("expected an 8-byte push at {at}, got opcode {:#04x}", bytes[at]));
    }
    let v = u64::from_le_bytes(bytes[at + 1..at + 9].try_into().expect("8 bytes"));
    if v > MAX_POSITION {
        return Err(format!("the int at {at} is negative"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_round_trip_and_a_malformed_region_is_refused() {
        let gap = GapState { lo: [1; 32], hi: [2; 32], root: [3; 32], count: 5313, next: 7 };
        assert_eq!(GapState::decode(&gap.encode()).unwrap(), gap);
        let commit = CommitState { commitment: [4; 32], funder: [5; 32], registry: [6; 32] };
        assert_eq!(CommitState::decode(&commit.encode()).unwrap(), commit);

        let mut negative = gap.encode();
        negative[116] = 0x80;
        assert!(GapState::decode(&negative).is_err());
        let mut bad_push = gap.encode();
        bad_push[99] = 0x07;
        assert!(GapState::decode(&bad_push).is_err());
        assert!(GapState::decode(&[0u8; GAP_STATE_LEN]).is_err());
        assert!(CommitState::decode(&[0u8; COMMIT_STATE_LEN]).is_err());
    }

    #[test]
    fn the_frontier_and_an_open_gap_follow_the_positions() {
        let gap = GapState { lo: [0; 32], hi: [0xff; 32], root: ZERO32, count: 0, next: 0 };
        assert!(!gap.is_frontier() && !gap.is_open(), "the genesis gap before the root is neither");
        let frontier = GapState { root: [9; 32], count: 3, next: 1, ..gap };
        assert!(frontier.is_frontier() && !frontier.is_open());
        let open = GapState { next: 3, ..frontier };
        assert!(!open.is_frontier() && open.is_open());
    }
}
