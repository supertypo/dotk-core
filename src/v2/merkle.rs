//! The migration list: one leaf per name, sorted by key, under a Merkle root.
//!
//! A leaf is `key ‖ len8(name) ‖ name ‖ ownerType ‖ owner`. It hashes as `blake3(0x00 ‖ leaf)` and
//! a node as `blake3(0x01 ‖ left ‖ right)`, so no node passes for a leaf. The tree pads to a power
//! of two with zero hashes, and a proof commits to its index through the side of each step.

use serde::{Deserialize, Serialize};

use crate::names;
use crate::state::{OwnerType, ZERO32};

/// The deepest proof the gap template checks, so the longest list has 65,536 leaves.
pub const MAX_DEPTH: u32 = 16;
pub const MAX_LEAVES: u64 = 1 << MAX_DEPTH;

const LEAF_TAG: u8 = 0x00;
const NODE_TAG: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leaf {
    pub name: String,
    pub owner_type: OwnerType,
    pub owner: [u8; 32],
}

impl Leaf {
    /// A leaf the covenant can migrate: a valid name and an owner that `migrate` can mint.
    pub fn new(name: &str, owner_type: OwnerType, owner: [u8; 32]) -> Result<Self, String> {
        names::validate(name)?;
        if owner_type == OwnerType::CovenantId {
            return Err("a migrated name never goes to a covenant-id owner".to_string());
        }
        if owner == ZERO32 {
            return Err("a leaf owner is zero".to_string());
        }
        Ok(Self { name: name.to_string(), owner_type, owner })
    }

    pub fn key(&self) -> [u8; 32] {
        names::key_of(&self.name)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(66 + self.name.len());
        out.extend_from_slice(&self.key());
        out.push(self.name.len() as u8);
        out.extend_from_slice(self.name.as_bytes());
        out.push(self.owner_type as u8);
        out.extend_from_slice(&self.owner);
        out
    }

    /// Checks the length, the key binding and the owner, as the covenant does.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let len = *bytes.get(32).ok_or("leaf is shorter than its key and length")? as usize;
        if bytes.len() != 66 + len {
            return Err(format!("a leaf with a {len}-byte name is {} bytes, got {}", 66 + len, bytes.len()));
        }
        let name = std::str::from_utf8(&bytes[33..33 + len]).map_err(|e| e.to_string())?;
        let owner_type =
            OwnerType::from_byte(bytes[33 + len]).ok_or_else(|| format!("unknown owner type {:#04x}", bytes[33 + len]))?;
        let leaf = Self::new(name, owner_type, bytes[34 + len..].try_into().expect("32 bytes"))?;
        if leaf.key()[..] != bytes[..32] {
            return Err(format!("leaf key does not hash from {name:?}"));
        }
        Ok(leaf)
    }

    pub fn hash(&self) -> [u8; 32] {
        leaf_hash(&self.encode())
    }
}

pub fn leaf_hash(leaf: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(leaf.len() + 1);
    buf.push(LEAF_TAG);
    buf.extend_from_slice(leaf);
    crate::blake3_32(&buf)
}

pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = NODE_TAG;
    buf[1..33].copy_from_slice(left);
    buf[33..].copy_from_slice(right);
    crate::blake3_32(&buf)
}

/// `ceil(log2 count)`, the number of steps in every proof of a list of `count` leaves.
pub fn depth(count: u64) -> u32 {
    if count <= 1 { 0 } else { 64 - (count - 1).leading_zeros() }
}

/// The leaves sorted by key, as the list orders them. Refuses a repeated key.
pub fn sorted(mut leaves: Vec<Leaf>) -> Result<Vec<Leaf>, String> {
    leaves.sort_by_key(|l| l.key());
    if leaves.windows(2).any(|w| w[0].key() == w[1].key()) {
        return Err("the list holds one name twice".to_string());
    }
    Ok(leaves)
}

fn levels(leaves: &[Leaf]) -> Result<Vec<Vec<[u8; 32]>>, String> {
    if leaves.is_empty() {
        return Err("an empty list has no root".to_string());
    }
    if leaves.len() as u64 > MAX_LEAVES {
        return Err(format!("{} leaves is more than the {MAX_LEAVES} a proof can reach", leaves.len()));
    }
    if leaves.windows(2).any(|w| w[0].key() >= w[1].key()) {
        return Err("the leaves are not in strict key order".to_string());
    }
    let width = 1usize << depth(leaves.len() as u64);
    let mut level: Vec<[u8; 32]> = leaves.iter().map(Leaf::hash).collect();
    level.resize(width, ZERO32);
    let mut out = vec![level];
    while out.last().expect("one level").len() > 1 {
        let next = out.last().expect("one level").chunks(2).map(|p| node_hash(&p[0], &p[1])).collect();
        out.push(next);
    }
    Ok(out)
}

/// The root of a list in strict key order.
pub fn root(leaves: &[Leaf]) -> Result<[u8; 32], String> {
    Ok(levels(leaves)?.last().expect("one level")[0])
}

/// The siblings from the leaf up, `depth(count)` of them, as `migrate` takes them.
pub fn proof(leaves: &[Leaf], index: usize) -> Result<Vec<u8>, String> {
    if index >= leaves.len() {
        return Err(format!("no leaf {index} in a list of {}", leaves.len()));
    }
    let levels = levels(leaves)?;
    let mut out = Vec::with_capacity(32 * (levels.len() - 1));
    let mut i = index;
    for level in &levels[..levels.len() - 1] {
        out.extend_from_slice(&level[i ^ 1]);
        i /= 2;
    }
    Ok(out)
}

/// The covenant's check: a proof of exactly `depth(count)` steps for `leaf` at `index`.
pub fn verify(root: &[u8; 32], count: u64, index: u64, leaf: &[u8], proof: &[u8]) -> bool {
    if count == 0 || count > MAX_LEAVES || index >= count || proof.len() != 32 * depth(count) as usize {
        return false;
    }
    let mut node = leaf_hash(leaf);
    let mut i = index;
    for sibling in proof.chunks(32) {
        let sibling: &[u8; 32] = sibling.try_into().expect("32-byte chunks");
        node = if i.is_multiple_of(2) { node_hash(&node, sibling) } else { node_hash(sibling, &node) };
        i /= 2;
    }
    node == *root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(n: usize) -> Vec<Leaf> {
        sorted((0..n).map(|i| Leaf::new(&format!("name{i}"), OwnerType::Pubkey, [7u8; 32]).unwrap()).collect()).unwrap()
    }

    #[test]
    fn every_leaf_proves_at_its_index_and_nowhere_else() {
        for n in [1usize, 2, 3, 5, 8, 13] {
            let leaves = list(n);
            let r = root(&leaves).unwrap();
            for (i, leaf) in leaves.iter().enumerate() {
                let p = proof(&leaves, i).unwrap();
                assert_eq!(p.len(), 32 * depth(n as u64) as usize);
                assert!(verify(&r, n as u64, i as u64, &leaf.encode(), &p), "leaf {i} of {n}");
                if n > 1 {
                    let other = (i + 1) % n;
                    assert!(!verify(&r, n as u64, other as u64, &leaf.encode(), &p), "leaf {i} of {n} at {other}");
                }
                assert!(!verify(&r, n as u64 + 1, i as u64, &leaf.encode(), &p) || depth(n as u64 + 1) == depth(n as u64));
            }
        }
    }

    #[test]
    fn no_node_passes_for_a_leaf_and_a_padded_slot_proves_nothing() {
        let leaves = list(3);
        let levels = levels(&leaves).unwrap();
        let r = root(&leaves).unwrap();
        let mut inner = levels[0][0].to_vec();
        inner.extend_from_slice(&levels[0][1]);
        assert!(!verify(&r, 3, 0, &inner, &levels[1][1]), "two children are no leaf");
        assert!(!verify(&r, 3, 3, &[], &proof(&leaves, 2).unwrap()), "the padded slot is past count");
    }

    #[test]
    fn a_leaf_decodes_only_with_its_key() {
        let leaf = Leaf::new("kaspa", OwnerType::ScriptHash, [9u8; 32]).unwrap();
        assert_eq!(Leaf::decode(&leaf.encode()).unwrap(), leaf);
        let mut wrong = leaf.encode();
        wrong[0] ^= 1;
        assert!(Leaf::decode(&wrong).is_err());
        assert!(Leaf::new("kaspa", OwnerType::CovenantId, [9u8; 32]).is_err());
        assert!(sorted(vec![leaf.clone(), leaf]).is_err());
        assert_eq!(depth(1), 0);
        assert_eq!(depth(2), 1);
        assert_eq!(depth(5313), 13);
        assert_eq!(depth(MAX_LEAVES), MAX_DEPTH);
    }
}
