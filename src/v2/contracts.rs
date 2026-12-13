use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use silverscript_abi::{ArtifactValue, SilAbiArtifact, TypeArtifact, encode_contract_entry_sig_script};

use crate::contracts::Template;
use crate::registry::{KEY_MAX, KEY_MIN};
use crate::state::{DEED_STATE_LEN, DeedState, ZERO32};
use crate::watch::GenesisBinding;

use super::merkle::Leaf;
use super::params::Params;
use super::state::{COMMIT_STATE_LEN, CommitState, GAP_STATE_LEN, GapState};

pub const GENESIS_VERSION: u32 = 7;

/// Dispatch is by KCC-1 tag over the name and argument types, so a rename orphans every UTXO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entrypoint {
    SetRoot,
    Migrate,
    Register,
    Merge,
    Absorbed,
    Transfer,
    Release,
    CommitRegister,
    CommitRefund,
}

impl Entrypoint {
    pub const GAP: [Entrypoint; 5] = [Self::SetRoot, Self::Migrate, Self::Register, Self::Merge, Self::Absorbed];
    pub const DEED: [Entrypoint; 2] = [Self::Transfer, Self::Release];
    pub const COMMIT: [Entrypoint; 2] = [Self::CommitRegister, Self::CommitRefund];

    pub fn signature(self) -> &'static str {
        match self {
            Self::SetRoot => "setRoot(byte[32],int,int)",
            Self::Migrate => "migrate(byte[],byte[],byte[],byte[])",
            Self::Register => "register(byte[],byte,byte[32],byte[32],byte[],byte[32],int,byte[],byte[])",
            Self::Merge => "merge()",
            Self::Absorbed => "absorbed()",
            Self::Transfer => "transfer(byte,byte[32],sig[],int)",
            Self::Release => "release(sig[],int)",
            Self::CommitRegister => "register(byte[],byte,byte[32],byte[],byte[32],byte[32],int,byte[],byte[])",
            Self::CommitRefund => "refund(byte[],int,int)",
        }
    }

    pub fn tag(self) -> [u8; 4] {
        crate::watch::dispatch_tag(self.signature())
    }

    pub fn arity(self) -> usize {
        match self {
            Self::Merge | Self::Absorbed => 0,
            Self::Release => 2,
            Self::SetRoot | Self::CommitRefund => 3,
            Self::Migrate | Self::Transfer => 4,
            Self::Register | Self::CommitRegister => 9,
        }
    }

    pub fn name(self) -> &'static str {
        self.signature().split('(').next().unwrap_or_default()
    }

    pub fn from_tag(tag: &[u8], candidates: &[Entrypoint]) -> Option<Entrypoint> {
        candidates.iter().copied().find(|e| e.tag() == tag)
    }
}

/// The deployment manifest of a migrated registry. The template hashes cover the bytecode alone,
/// so a client that trusts a manifest trusts its `params` with it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenesisFile {
    #[serde(default)]
    pub version: u32,
    pub network: String,
    pub registry_covenant_id: String,
    pub gap_abi: SilAbiArtifact,
    pub deed_abi: SilAbiArtifact,
    pub commit_abi: SilAbiArtifact,
    pub gap_template_hash: String,
    pub deed_template_hash: String,
    pub commit_template_hash: String,
    pub params: Params,
    #[serde(default)]
    pub genesis_binding: Option<GenesisBinding>,
}

/// The three templates of a migrated registry and their ABIs.
pub struct Templates {
    pub params: Params,
    pub deed: Template,
    pub gap: Template,
    pub commit: Template,
    deed_abi: SilAbiArtifact,
    gap_abi: SilAbiArtifact,
    commit_abi: SilAbiArtifact,
}

fn sole_contract(abi: &SilAbiArtifact) -> Result<&str> {
    let mut names = abi.contracts.keys();
    match (names.next(), names.next()) {
        (Some(name), None) => Ok(name.as_str()),
        _ => Err(anyhow!("abi artifact must describe exactly one contract, got {}", abi.contracts.len())),
    }
}

fn pinned_template(abi: &SilAbiArtifact, expected_hash: &str, state_len: usize, what: &str) -> Result<Template> {
    let contract = abi.contracts.get(sole_contract(abi)?).expect("sole_contract returned a key of this map");
    let bytecode = &contract.compiled.bytecode;
    let span = &contract.compiled.state_span;
    let end = span.offset.checked_add(span.len).ok_or_else(|| anyhow!("{what} state span overflows"))?;
    ensure!(end <= bytecode.len(), "{what} state span lies outside its bytecode");
    let template = Template { bytecode: bytecode.clone(), state_start: span.offset, state_len: span.len };
    ensure!(template.state_len == state_len, "{what} template state layout is {} bytes, expected {state_len}", template.state_len);
    let got = faster_hex::hex_string(&template.template_hash());
    ensure!(got == expected_hash, "{what} template bytecode hashes to {got}, but the deployment pins {expected_hash}");
    Ok(template)
}

/// Only the leaf types the templates use reach the ABI codec, and the dispatch tags must match.
fn check_abi_shape(abi: &SilAbiArtifact, entries: &[Entrypoint], what: &str) -> Result<()> {
    fn leaf(ty: &TypeArtifact) -> bool {
        match ty {
            TypeArtifact::Int | TypeArtifact::Bool | TypeArtifact::Byte | TypeArtifact::Bytes | TypeArtifact::Sig => true,
            TypeArtifact::FixedBytes { .. } => true,
            TypeArtifact::DynamicArray { item } => matches!(**item, TypeArtifact::Sig),
            _ => false,
        }
    }
    let contract = abi.contracts.get(sole_contract(abi)?).expect("sole_contract returned a key of this map");
    for field in &contract.runtime_state.fields {
        ensure!(leaf(&field.ty), "{what} abi: state field {} has a type this build does not encode", field.name);
    }
    ensure!(
        contract.entries.len() == entries.len(),
        "{what} abi publishes {} entrypoints, expected {}",
        contract.entries.len(),
        entries.len()
    );
    for entry in entries {
        let published = contract.entries.get(entry.name()).ok_or_else(|| anyhow!("{what} abi has no {}", entry.name()))?;
        ensure!(
            *published.dispatch_tag.as_bytes() == entry.tag(),
            "{what} abi: {} has a dispatch tag this build does not know",
            entry.name()
        );
        for param in &published.params {
            ensure!(leaf(&param.ty), "{what} abi: {} takes a type this build does not encode", entry.name());
        }
    }
    Ok(())
}

fn av_sig_array(sig: Option<&[u8]>) -> ArtifactValue {
    ArtifactValue::Array(sig.map(|s| vec![ArtifactValue::Bytes(s.to_vec())]).unwrap_or_default())
}

fn av32(v: &[u8; 32]) -> ArtifactValue {
    ArtifactValue::Bytes(v.to_vec())
}

fn av_bytes(v: &[u8]) -> ArtifactValue {
    ArtifactValue::Bytes(v.to_vec())
}

impl Templates {
    pub fn from_manifest(g: &GenesisFile) -> Result<Self> {
        ensure!(g.version == GENESIS_VERSION, "manifest version {} is not the {GENESIS_VERSION} this build reads", g.version);
        g.params.validate().map_err(|e| anyhow!("params: {e}"))?;
        check_abi_shape(&g.gap_abi, &Entrypoint::GAP, "gap")?;
        check_abi_shape(&g.deed_abi, &Entrypoint::DEED, "deed")?;
        check_abi_shape(&g.commit_abi, &Entrypoint::COMMIT, "commit")?;
        for (abi, what) in [(&g.gap_abi, "gap"), (&g.deed_abi, "deed"), (&g.commit_abi, "commit")] {
            abi.check_consistency().map_err(|e| anyhow!("{what} abi: {e}"))?;
        }
        Ok(Self {
            params: g.params.clone(),
            deed: pinned_template(&g.deed_abi, &g.deed_template_hash, DEED_STATE_LEN, "deed")?,
            gap: pinned_template(&g.gap_abi, &g.gap_template_hash, GAP_STATE_LEN, "gap")?,
            commit: pinned_template(&g.commit_abi, &g.commit_template_hash, COMMIT_STATE_LEN, "commit")?,
            deed_abi: g.deed_abi.clone(),
            gap_abi: g.gap_abi.clone(),
            commit_abi: g.commit_abi.clone(),
        })
    }

    pub fn gap_abi(&self) -> &SilAbiArtifact {
        &self.gap_abi
    }

    pub fn deed_abi(&self) -> &SilAbiArtifact {
        &self.deed_abi
    }

    pub fn commit_abi(&self) -> &SilAbiArtifact {
        &self.commit_abi
    }

    /// The whole keyspace with no root, which the deployment mints.
    pub fn genesis_gap(&self) -> GapState {
        GapState { lo: KEY_MIN, hi: KEY_MAX, root: ZERO32, count: 0, next: 0 }
    }

    /// The bare P2SH script public key of a commit.
    pub fn commit_spk(&self, state: &CommitState) -> Result<Vec<u8>> {
        self.commit.p2sh_spk(&state.encode())
    }

    fn sig_script(&self, abi: &SilAbiArtifact, func: &str, args: Vec<ArtifactValue>, redeem: Vec<u8>) -> Result<Vec<u8>> {
        let mut script = encode_contract_entry_sig_script(abi, sole_contract(abi)?, func, &args)
            .map_err(|e| anyhow!("building sigscript for {func}: {e}"))?;
        script.extend(crate::watch::push_data(&redeem));
        Ok(script)
    }

    pub fn set_root_sig_script(&self, gap: &GapState, root: &[u8; 32], count: u64, witness: i64) -> Result<Vec<u8>> {
        let redeem = self.gap.materialize(&gap.encode())?;
        let count = i64::try_from(count).context("count")?;
        self.sig_script(&self.gap_abi, "setRoot", vec![av32(root), ArtifactValue::Int(count), ArtifactValue::Int(witness)], redeem)
    }

    pub fn migrate_sig_script(&self, gap: &GapState, leaf: &[u8], proof: &[u8]) -> Result<Vec<u8>> {
        let redeem = self.gap.materialize(&gap.encode())?;
        let args = vec![av_bytes(leaf), av_bytes(proof), av_bytes(self.deed.prefix()), av_bytes(self.deed.suffix())];
        self.sig_script(&self.gap_abi, "migrate", args, redeem)
    }

    /// The gap's side of a register. The name is not validated, so a test reaches the engine.
    #[allow(clippy::too_many_arguments)]
    pub fn register_sig_script(
        &self,
        gap: &GapState,
        name: &[u8],
        owner_type: u8,
        owner: &[u8; 32],
        salt: &[u8; 32],
        funder_spk: &[u8],
        card_hash: &[u8; 32],
        commit_idx: i64,
    ) -> Result<Vec<u8>> {
        let redeem = self.gap.materialize(&gap.encode())?;
        let args = vec![
            av_bytes(name),
            ArtifactValue::Byte(owner_type),
            av32(owner),
            av32(salt),
            av_bytes(funder_spk),
            av32(card_hash),
            ArtifactValue::Int(commit_idx),
            av_bytes(self.deed.prefix()),
            av_bytes(self.deed.suffix()),
        ];
        self.sig_script(&self.gap_abi, "register", args, redeem)
    }

    pub fn merge_sig_script(&self, pred: &GapState) -> Result<Vec<u8>> {
        self.sig_script(&self.gap_abi, "merge", vec![], self.gap.materialize(&pred.encode())?)
    }

    pub fn absorbed_sig_script(&self, succ: &GapState) -> Result<Vec<u8>> {
        self.sig_script(&self.gap_abi, "absorbed", vec![], self.gap.materialize(&succ.encode())?)
    }

    pub fn transfer_sig_script(
        &self,
        deed: &DeedState,
        new_owner_type: u8,
        new_owner: &[u8; 32],
        witness: i64,
        sig: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let redeem = self.deed.materialize(&deed.encode())?;
        let args = vec![ArtifactValue::Byte(new_owner_type), av32(new_owner), av_sig_array(sig), ArtifactValue::Int(witness)];
        self.sig_script(&self.deed_abi, "transfer", args, redeem)
    }

    pub fn release_sig_script(&self, deed: &DeedState, witness: i64, sig: Option<&[u8]>) -> Result<Vec<u8>> {
        let redeem = self.deed.materialize(&deed.encode())?;
        self.sig_script(&self.deed_abi, "release", vec![av_sig_array(sig), ArtifactValue::Int(witness)], redeem)
    }

    /// The commit's side of a register.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_register_sig_script(
        &self,
        commit: &CommitState,
        name: &[u8],
        owner_type: u8,
        owner: &[u8; 32],
        funder_spk: &[u8],
        card_hash: &[u8; 32],
        salt: &[u8; 32],
        funder_idx: i64,
    ) -> Result<Vec<u8>> {
        let redeem = self.commit.materialize(&commit.encode())?;
        let args = vec![
            av_bytes(name),
            ArtifactValue::Byte(owner_type),
            av32(owner),
            av_bytes(funder_spk),
            av32(card_hash),
            av32(salt),
            ArtifactValue::Int(funder_idx),
            av_bytes(self.deed.prefix()),
            av_bytes(self.deed.suffix()),
        ];
        self.sig_script(&self.commit_abi, "register", args, redeem)
    }

    pub fn commit_refund_sig_script(&self, commit: &CommitState, funder_spk: &[u8], funder_idx: i64, out_idx: i64) -> Result<Vec<u8>> {
        let redeem = self.commit.materialize(&commit.encode())?;
        let args = vec![av_bytes(funder_spk), ArtifactValue::Int(funder_idx), ArtifactValue::Int(out_idx)];
        self.sig_script(&self.commit_abi, "refund", args, redeem)
    }

    /// The migrated deed of a leaf.
    pub fn deed_of_leaf(leaf: &Leaf) -> DeedState {
        DeedState::active(leaf.key(), leaf.owner_type, leaf.owner, crate::names::padded_name(&leaf.name))
    }
}

impl GenesisFile {
    /// The binding of a group that holds only the genesis gap, derived from the templates.
    pub fn binding_over_genesis_gap(t: &Templates, authorizing_outpoint: crate::intents::Outpoint) -> Result<GenesisBinding> {
        let state = t.genesis_gap().encode();
        Ok(GenesisBinding {
            authorizing_outpoint: authorizing_outpoint.into(),
            output_index: 0,
            authorized_outputs: vec![crate::watch::AuthorizedOutput {
                index: 0,
                value: t.params.gap_value,
                script_version: 0,
                script_public_key: faster_hex::hex_string(&t.gap.p2sh_spk(&state)?),
                redeem_script: faster_hex::hex_string(&t.gap.materialize(&state)?),
                state: faster_hex::hex_string(&state),
            }],
        })
    }

    /// Proves the covenant id was minted over the genesis gap alone.
    pub fn verify_genesis_binding(&self) -> Result<()> {
        let binding = self.genesis_binding.as_ref().ok_or_else(|| anyhow!("manifest records no genesisBinding"))?;
        let t = Templates::from_manifest(self)?;
        let expected = Self::binding_over_genesis_gap(&t, binding.authorizing_outpoint.outpoint())?;
        ensure!(*binding == expected, "genesisBinding does not match the group derived from the templates and params");
        let spk = t.gap.p2sh_spk(&t.genesis_gap().encode())?;
        let id = crate::intents::genesis_covenant_id(&binding.authorizing_outpoint.outpoint(), 0, t.params.gap_value, &spk)?;
        ensure!(
            id == self.registry_covenant_id,
            "the genesis binding gives covenant id {id}, the manifest declares {}",
            self.registry_covenant_id
        );
        Ok(())
    }
}
