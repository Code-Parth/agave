#![cfg(feature = "agave-unstable-api")]
//! Collection of reserved account keys that cannot be write-locked by transactions.
//! New reserved account keys may be added as long as they specify a feature
//! gate that transitions the key into read-only at an epoch boundary.
#![cfg_attr(feature = "frozen-abi", feature(min_specialization))]
#![cfg_attr(docsrs, feature(doc_cfg))]
use {
    agave_feature_set::FeatureSet,
    solana_pubkey::{Pubkey, PubkeyHasherBuilder},
    solana_sdk_ids::{
        address_lookup_table, bpf_loader, bpf_loader_deprecated, bpf_loader_upgradeable,
        compute_budget, config, ed25519_program, feature, loader_v4, native_loader,
        secp256k1_program, secp256r1_program, stake, system_program, sysvar, vote,
        zk_elgamal_proof_program, zk_token_proof_program,
    },
    std::collections::{HashMap, HashSet},
};

/// Set of reserved account keys hashed with [`PubkeyHasherBuilder`].
///
/// `reserved_account_keys` is queried once per account key of every transaction
/// the validator ingests, which makes the default SipHash-based `RandomState`
/// a measurable cost on the banking stage hot path. The set itself is a small,
/// fixed, validator-constructed collection (builtin programs and sysvars) that
/// is never populated from transaction data, so the hash-flooding threat model
/// that motivates SipHash does not apply here.
pub type ReservedKeySet = HashSet<Pubkey, PubkeyHasherBuilder>;

// ReservedAccountKeys is not serialized into or deserialized from bank
// snapshots but the bank requires this trait to be implemented anyways.
#[cfg(feature = "frozen-abi")]
impl ::solana_frozen_abi::abi_example::AbiExample for ReservedAccountKeys {
    fn example() -> Self {
        // ReservedAccountKeys is not Serialize so just rely on Default.
        ReservedAccountKeys::default()
    }
}

/// `ReservedAccountKeys` holds the set of currently active/inactive
/// account keys that are reserved by the protocol and may not be write-locked
/// during transaction processing.
#[derive(Debug, Clone, PartialEq)]
pub struct ReservedAccountKeys {
    /// Set of currently active reserved account keys
    ///
    /// Kept hashed with the default `RandomState` because `solana-message` and
    /// `solana-transaction` accept only `&HashSet<Pubkey>`. Prefer
    /// [`ReservedAccountKeys::active_fast`] on hot paths that can accept any
    /// `BuildHasher`.
    ///
    /// Private so it cannot be mutated independently of `active_fast`; read it
    /// through [`ReservedAccountKeys::active`].
    active: HashSet<Pubkey>,
    /// Same contents as `active`, hashed with [`PubkeyHasherBuilder`]
    ///
    /// Invariant: `active_fast` always holds exactly the same keys as `active`.
    /// Both fields are private and are only ever updated together, which makes
    /// the two representations impossible to desynchronize from outside.
    active_fast: ReservedKeySet,
    /// Set of currently inactive reserved account keys that will be moved to the
    /// active set when their feature id is activated
    inactive: HashMap<Pubkey, Pubkey>,
}

impl Default for ReservedAccountKeys {
    fn default() -> Self {
        Self::new(&RESERVED_ACCOUNTS)
    }
}

impl ReservedAccountKeys {
    /// Compute a set of active / inactive reserved account keys from a list of
    /// keys with a designated feature id. If a reserved account key doesn't
    /// designate a feature id, it's already activated and should be inserted
    /// into the active set. If it does have a feature id, insert the key and
    /// its feature id into the inactive map.
    pub fn new(reserved_accounts: &[ReservedAccount]) -> Self {
        let active: HashSet<Pubkey> = reserved_accounts
            .iter()
            .filter(|reserved| reserved.feature_id.is_none())
            .map(|reserved| reserved.key)
            .collect();
        Self {
            active_fast: active.iter().copied().collect(),
            active,
            inactive: reserved_accounts
                .iter()
                .filter_map(|ReservedAccount { key, feature_id }| {
                    feature_id.as_ref().map(|feature_id| (*key, *feature_id))
                })
                .collect(),
        }
    }

    /// Compute a set with all reserved keys active, regardless of whether their
    /// feature was activated. This is not to be used by the runtime. Useful for
    /// off-chain utilities that need to filter out reserved accounts.
    pub fn new_all_activated() -> Self {
        Self {
            active: Self::all_keys_iter().copied().collect(),
            active_fast: Self::all_keys_iter().copied().collect(),
            inactive: HashMap::default(),
        }
    }

    /// Returns whether the specified key is reserved
    pub fn is_reserved(&self, key: &Pubkey) -> bool {
        self.active_fast.contains(key)
    }

    /// Set of currently active reserved account keys
    pub fn active(&self) -> &HashSet<Pubkey> {
        &self.active
    }

    /// Set of currently active reserved account keys, hashed with
    /// [`PubkeyHasherBuilder`]
    ///
    /// Holds the same keys as [`ReservedAccountKeys::active`]. Prefer this on
    /// hot paths that are generic over `BuildHasher`.
    pub fn active_fast(&self) -> &ReservedKeySet {
        &self.active_fast
    }

    /// Mark a key as active, keeping both representations in sync
    ///
    /// Returns whether the key was newly inserted.
    pub fn insert_active(&mut self, key: Pubkey) -> bool {
        self.active_fast.insert(key);
        self.active.insert(key)
    }

    /// Move inactive reserved account keys to the active set if their feature
    /// is active.
    pub fn update_active_set(&mut self, feature_set: &FeatureSet) {
        self.inactive.retain(|reserved_key, feature_id| {
            if feature_set.is_active(feature_id) {
                self.active.insert(*reserved_key);
                self.active_fast.insert(*reserved_key);
                debug_assert_eq!(self.active.len(), self.active_fast.len());
                false
            } else {
                true
            }
        });
    }

    /// Return an iterator over all active / inactive reserved keys. This is not
    /// to be used by the runtime. Useful for off-chain utilities that need to
    /// filter out reserved accounts.
    pub fn all_keys_iter() -> impl Iterator<Item = &'static Pubkey> {
        RESERVED_ACCOUNTS
            .iter()
            .map(|reserved_key| &reserved_key.key)
    }

    /// Return an empty set of reserved keys for visibility when using in
    /// tests where the dynamic reserved key set is not available
    pub fn empty_key_set() -> HashSet<Pubkey> {
        HashSet::default()
    }

    /// Return an empty set of reserved keys hashed with [`PubkeyHasherBuilder`],
    /// for visibility when using in tests where the dynamic reserved key set is
    /// not available
    pub fn empty_fast_key_set() -> ReservedKeySet {
        ReservedKeySet::default()
    }
}

/// `ReservedAccount` represents a reserved account that will not be
/// write-lockable by transactions. If a feature id is set, the account will
/// become read-only only after the feature has been activated.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ReservedAccount {
    key: Pubkey,
    feature_id: Option<Pubkey>,
}

impl ReservedAccount {
    pub fn new_pending(key: Pubkey, feature_id: Pubkey) -> Self {
        Self {
            key,
            feature_id: Some(feature_id),
        }
    }

    pub fn new_active(key: Pubkey) -> Self {
        Self {
            key,
            feature_id: None,
        }
    }
}

// New reserved accounts should be added in alphabetical order and must specify
// a feature id for activation. Reserved accounts cannot be removed from this
// list without breaking consensus.
static RESERVED_ACCOUNTS: std::sync::LazyLock<Vec<ReservedAccount>> =
    std::sync::LazyLock::new(|| {
        vec![
            // builtin programs
            ReservedAccount::new_active(address_lookup_table::id()),
            ReservedAccount::new_active(bpf_loader::id()),
            ReservedAccount::new_active(bpf_loader_deprecated::id()),
            ReservedAccount::new_active(bpf_loader_upgradeable::id()),
            ReservedAccount::new_active(compute_budget::id()),
            ReservedAccount::new_active(config::id()),
            ReservedAccount::new_active(ed25519_program::id()),
            ReservedAccount::new_active(feature::id()),
            // "Loader V4" must remain a reserved account key, since it cannot
            // be removed without breaking consensus.
            // We will use this address eventually.
            ReservedAccount::new_active(loader_v4::id()),
            ReservedAccount::new_active(secp256k1_program::id()),
            ReservedAccount::new_active(secp256r1_program::id()),
            #[allow(deprecated)]
            ReservedAccount::new_active(stake::config::id()),
            ReservedAccount::new_active(stake::id()),
            ReservedAccount::new_active(system_program::id()),
            ReservedAccount::new_active(vote::id()),
            ReservedAccount::new_active(zk_elgamal_proof_program::id()),
            ReservedAccount::new_active(zk_token_proof_program::id()),
            // sysvars
            ReservedAccount::new_active(sysvar::clock::id()),
            ReservedAccount::new_active(sysvar::epoch_rewards::id()),
            ReservedAccount::new_active(sysvar::epoch_schedule::id()),
            #[allow(deprecated)]
            ReservedAccount::new_active(sysvar::fees::id()),
            ReservedAccount::new_active(sysvar::instructions::id()),
            ReservedAccount::new_active(sysvar::last_restart_slot::id()),
            #[allow(deprecated)]
            ReservedAccount::new_active(sysvar::recent_blockhashes::id()),
            ReservedAccount::new_active(sysvar::rent::id()),
            ReservedAccount::new_active(sysvar::rewards::id()),
            ReservedAccount::new_active(sysvar::slot_hashes::id()),
            ReservedAccount::new_active(sysvar::slot_history::id()),
            ReservedAccount::new_active(sysvar::stake_history::id()),
            // other
            ReservedAccount::new_active(native_loader::id()),
            ReservedAccount::new_active(sysvar::id()),
        ]
    });

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_reserved() {
        let feature_id = Pubkey::new_unique();
        let active_reserved_account = ReservedAccount::new_active(Pubkey::new_unique());
        let pending_reserved_account =
            ReservedAccount::new_pending(Pubkey::new_unique(), feature_id);
        let reserved_account_keys =
            ReservedAccountKeys::new(&[active_reserved_account, pending_reserved_account]);

        assert!(
            reserved_account_keys.is_reserved(&active_reserved_account.key),
            "active reserved accounts should be inserted into the active set"
        );
        assert!(
            !reserved_account_keys.is_reserved(&pending_reserved_account.key),
            "pending reserved accounts should NOT be inserted into the active set"
        );
    }

    #[test]
    fn test_update_active_set() {
        let feature_ids = [Pubkey::new_unique(), Pubkey::new_unique()];
        let active_reserved_key = Pubkey::new_unique();
        let pending_reserved_keys = [Pubkey::new_unique(), Pubkey::new_unique()];
        let reserved_accounts = vec![
            ReservedAccount::new_active(active_reserved_key),
            ReservedAccount::new_pending(pending_reserved_keys[0], feature_ids[0]),
            ReservedAccount::new_pending(pending_reserved_keys[1], feature_ids[1]),
        ];

        let mut reserved_account_keys = ReservedAccountKeys::new(&reserved_accounts);
        assert!(reserved_account_keys.is_reserved(&active_reserved_key));
        assert!(!reserved_account_keys.is_reserved(&pending_reserved_keys[0]));
        assert!(!reserved_account_keys.is_reserved(&pending_reserved_keys[1]));

        // Updating the active set with a default feature set should be a no-op
        let previous_reserved_account_keys = reserved_account_keys.clone();
        let mut feature_set = FeatureSet::default();
        reserved_account_keys.update_active_set(&feature_set);
        assert_eq!(reserved_account_keys, previous_reserved_account_keys);

        // Updating the active set with an activated feature should also activate
        // the corresponding reserved key from inactive to active
        feature_set.activate(&feature_ids[0], 0);
        reserved_account_keys.update_active_set(&feature_set);

        assert!(reserved_account_keys.is_reserved(&active_reserved_key));
        assert!(reserved_account_keys.is_reserved(&pending_reserved_keys[0]));
        assert!(!reserved_account_keys.is_reserved(&pending_reserved_keys[1]));

        // Update the active set again to ensure that the inactive map is
        // properly retained
        feature_set.activate(&feature_ids[1], 0);
        reserved_account_keys.update_active_set(&feature_set);

        assert!(reserved_account_keys.is_reserved(&active_reserved_key));
        assert!(reserved_account_keys.is_reserved(&pending_reserved_keys[0]));
        assert!(reserved_account_keys.is_reserved(&pending_reserved_keys[1]));
    }

    /// `active` and `active_fast` hold the same keys under different hashers,
    /// so every constructor and mutation must keep them in lockstep.
    #[test]
    fn test_active_fast_matches_active() {
        let assert_in_sync = |keys: &ReservedAccountKeys, context: &str| {
            let active_fast_as_default_hasher: HashSet<Pubkey> =
                keys.active_fast().iter().copied().collect();
            assert_eq!(
                keys.active, active_fast_as_default_hasher,
                "active and active_fast diverged: {context}"
            );
        };

        assert_in_sync(&ReservedAccountKeys::default(), "default");
        assert_in_sync(&ReservedAccountKeys::new_all_activated(), "all activated");

        let feature_ids = [Pubkey::new_unique(), Pubkey::new_unique()];
        let reserved_accounts = vec![
            ReservedAccount::new_active(Pubkey::new_unique()),
            ReservedAccount::new_pending(Pubkey::new_unique(), feature_ids[0]),
            ReservedAccount::new_pending(Pubkey::new_unique(), feature_ids[1]),
        ];
        let mut reserved_account_keys = ReservedAccountKeys::new(&reserved_accounts);
        assert_in_sync(&reserved_account_keys, "new");

        // Each activation must land in both sets
        let mut feature_set = FeatureSet::default();
        for (index, feature_id) in feature_ids.iter().enumerate() {
            feature_set.activate(feature_id, 0);
            reserved_account_keys.update_active_set(&feature_set);
            assert_in_sync(
                &reserved_account_keys,
                &format!("after activating feature {index}"),
            );
        }

        // Direct insertion must land in both sets too
        let extra_key = Pubkey::new_unique();
        assert!(reserved_account_keys.insert_active(extra_key));
        assert!(!reserved_account_keys.insert_active(extra_key));
        assert!(reserved_account_keys.is_reserved(&extra_key));
        assert_in_sync(&reserved_account_keys, "after insert_active");

        assert_eq!(
            ReservedAccountKeys::empty_fast_key_set().len(),
            ReservedAccountKeys::empty_key_set().len(),
            "empty key sets should agree"
        );
    }
}
