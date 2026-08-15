//! Benchmarks for resolving a `SanitizedTransactionView` into a
//! `ResolvedTransactionView`.
//!
//! Resolution performs one `reserved_account_keys` lookup per writable account
//! key of the transaction, so this is where the hasher backing that set shows
//! up. The benches below run the identical workload against the same reserved
//! keys hashed two ways -- the default SipHash-based `RandomState` that the
//! runtime uses today, and `PubkeyHasherBuilder` -- so the two can be compared
//! directly.

use {
    agave_reserved_account_keys::ReservedAccountKeys,
    agave_transaction_view::{
        resolved_transaction_view::ResolvedTransactionView,
        transaction_view::SanitizedTransactionView,
    },
    criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main},
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::{
        Message,
        v0::{LoadedAddresses, MessageAddressTableLookup},
    },
    solana_pubkey::{Pubkey, PubkeyHasherBuilder},
    solana_runtime_transaction::sanitize_config::sanitize_config,
    solana_signer::Signer,
    solana_transaction::{Transaction, versioned::VersionedTransaction},
    std::{collections::HashSet, hint::black_box},
};

/// Static account key counts to measure.
///
/// A transaction must fit in a 1232-byte packet and every static key costs 32
/// bytes, which caps how many keys can be carried inline. Larger account sets
/// are reached through address lookup tables instead -- see [`LOADED_COUNTS`].
const STATIC_ACCOUNT_COUNTS: [usize; 3] = [3, 16, 32];

/// Address-lookup-table resolved account counts to measure.
///
/// Resolution walks static and loaded keys alike, so these exercise the same
/// per-key lookup at the account counts real packed transactions reach.
const LOADED_COUNTS: [usize; 3] = [32, 64, 128];

/// Serialize a legacy transaction carrying `num_accounts` static keys, of which
/// `num_reserved` are real reserved account keys.
///
/// Mixing in reserved keys matters: a lookup that hits and a lookup that misses
/// take different paths through the table, and real transactions routinely
/// reference reserved keys such as the system program and the sysvars.
fn serialize_legacy_transaction(num_accounts: usize, num_reserved: usize) -> Vec<u8> {
    let payer = Keypair::new();
    let reserved_keys = ReservedAccountKeys::default();
    let mut reserved_keys_iter = reserved_keys.active.iter().copied().cycle();

    // Account 0 is the payer and the last account is the program id, so the
    // instruction supplies the remainder.
    let num_instruction_accounts = num_accounts.saturating_sub(2);
    let account_metas: Vec<AccountMeta> = (0..num_instruction_accounts)
        .map(|index| {
            if index < num_reserved {
                // Reserved keys may not be write-locked, so request them read-only.
                AccountMeta::new_readonly(
                    reserved_keys_iter.next().expect("cycle is non-empty"),
                    false,
                )
            } else {
                AccountMeta::new(Pubkey::new_unique(), false)
            }
        })
        .collect();

    let instruction = Instruction::new_with_bytes(Pubkey::new_unique(), &[], account_metas);
    let message = Message::new(&[instruction], Some(&payer.pubkey()));
    let transaction = Transaction::new(&[&payer], message, Hash::new_unique());

    wincode::serialize(&VersionedTransaction::from(transaction)).expect("serializes")
}

/// Serialize a v0 transaction that resolves `num_loaded` keys through an
/// address lookup table, returning the bytes alongside the addresses the
/// runtime would have loaded for it.
fn serialize_v0_transaction(num_loaded: usize) -> (Vec<u8>, LoadedAddresses) {
    let payer = Keypair::new();
    let program_id = Pubkey::new_unique();

    // Split the resolved addresses evenly between writable and readonly.
    let num_writable = num_loaded.saturating_div(2);
    let num_readonly = num_loaded.saturating_sub(num_writable);

    let message = solana_message::v0::Message {
        header: solana_message::MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1,
        },
        account_keys: vec![payer.pubkey(), program_id],
        recent_blockhash: Hash::new_unique(),
        instructions: vec![solana_message::compiled_instruction::CompiledInstruction {
            program_id_index: 1,
            accounts: vec![],
            data: vec![],
        }],
        address_table_lookups: vec![MessageAddressTableLookup {
            account_key: Pubkey::new_unique(),
            writable_indexes: (0..num_writable as u8).collect(),
            readonly_indexes: (num_writable as u8..num_loaded as u8).collect(),
        }],
    };

    let transaction =
        VersionedTransaction::try_new(solana_message::VersionedMessage::V0(message), &[&payer])
            .expect("signs");

    let loaded_addresses = LoadedAddresses {
        writable: (0..num_writable).map(|_| Pubkey::new_unique()).collect(),
        readonly: (0..num_readonly).map(|_| Pubkey::new_unique()).collect(),
    };

    (
        wincode::serialize(&transaction).expect("serializes"),
        loaded_addresses,
    )
}

/// Parse and sanitize the view that resolution consumes.
///
/// Runs in the untimed `iter_batched` setup phase so that only the resolve step
/// itself is measured.
fn sanitized_view(bytes: &[u8]) -> SanitizedTransactionView<&[u8]> {
    SanitizedTransactionView::try_new_sanitized(bytes, &sanitize_config()).expect("sanitizes")
}

/// Measure resolution of `bytes` under both hashers.
fn bench_both_hashers(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    id: usize,
    bytes: &[u8],
    loaded_addresses: Option<LoadedAddresses>,
) {
    // The same reserved keys, hashed two ways.
    let reserved_siphash = ReservedAccountKeys::default().active;
    let reserved_pubkey_hasher: HashSet<Pubkey, PubkeyHasherBuilder> =
        reserved_siphash.iter().copied().collect();

    group.throughput(Throughput::Elements(1));

    group.bench_with_input(BenchmarkId::new("random_state", id), &id, |bencher, _| {
        bencher.iter_batched(
            || (sanitized_view(bytes), loaded_addresses.clone()),
            |(view, loaded)| {
                ResolvedTransactionView::try_new(view, loaded, black_box(&reserved_siphash))
                    .expect("resolves")
            },
            BatchSize::SmallInput,
        );
    });

    group.bench_with_input(BenchmarkId::new("pubkey_hasher", id), &id, |bencher, _| {
        bencher.iter_batched(
            || (sanitized_view(bytes), loaded_addresses.clone()),
            |(view, loaded)| {
                ResolvedTransactionView::try_new(view, loaded, black_box(&reserved_pubkey_hasher))
                    .expect("resolves")
            },
            BatchSize::SmallInput,
        );
    });
}

fn bench_resolve_static(c: &mut Criterion) {
    for (label, num_reserved) in [("no_reserved_keys", 0), ("with_reserved_keys", 4)] {
        let mut group = c.benchmark_group(format!("resolve_static/{label}"));
        for num_accounts in STATIC_ACCOUNT_COUNTS {
            let bytes = serialize_legacy_transaction(num_accounts, num_reserved);
            bench_both_hashers(&mut group, num_accounts, &bytes, None);
        }
        group.finish();
    }
}

fn bench_resolve_with_lookup_table(c: &mut Criterion) {
    let mut group = c.benchmark_group("resolve_with_lookup_table");
    for num_loaded in LOADED_COUNTS {
        let (bytes, loaded_addresses) = serialize_v0_transaction(num_loaded);
        bench_both_hashers(&mut group, num_loaded, &bytes, Some(loaded_addresses));
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_resolve_static,
    bench_resolve_with_lookup_table
);
criterion_main!(benches);
