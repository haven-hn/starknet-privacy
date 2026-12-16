//! Incoming sync orchestrator.
//!
//! Composes paginated channel, subchannel, and note discovery into a
//! single [`sync_incoming_state`] call that advances a [`DiscoveryCursor`].
//!
//! Channel and subchannel processing is concurrent via [`FuturesUnordered`].

use futures::stream::{FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use starknet_types_core::felt::Felt;

use tracing::{debug, instrument, trace};

use crate::discovery::incoming_channels::{discover_incoming_channels_paginated, IncomingChannel};
use crate::discovery::notes::{discover_notes_paginated, spent_among, take_recheck, DecryptedNote};
use crate::discovery::subchannels::discover_subchannels_paginated;
use crate::discovery::DiscoveryError;
use crate::discovery::{ChannelCursor, CursorLimits, DiscoveryCursor, SubchannelCursor};
use crate::io_budget::IoBudget;
use crate::privacy_pool::felt_hex;
use crate::privacy_pool::types::SecretFelt;
use crate::privacy_pool::views::IViews;

/// Result of a single incoming state sync run.
#[derive(Debug, Clone, Serialize)]
pub struct SyncIncomingStateResult {
    /// Discovered incoming channels (one per sender).
    pub channels: Vec<IncomingChannel>,
    /// Discovered incoming subchannels (one per sender×token pair).
    pub subchannels: Vec<IncomingSubchannel>,
    /// Discovered notes with sender and token context.
    pub notes: Vec<DecryptedNote>,
    /// Updated cursor for the next run. Discovery is complete when
    /// `cursor.is_complete()` returns `true`.
    pub cursor: DiscoveryCursor,
}

/// Discovered data for a single incoming subchannel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingSubchannel {
    /// The sender's address (foreign key to channel).
    pub sender_addr: Felt,
    /// The token address.
    pub token: Felt,
}

/// Result of processing a single channel (internal).
struct ProcessChannelResult {
    sender_addr: Felt,
    subchannels: Vec<IncomingSubchannel>,
    notes: Vec<DecryptedNote>,
    cursor: ChannelCursor,
}

/// Result of processing a single subchannel (internal).
struct ProcessSubchannelResult {
    token: Felt,
    notes: Vec<DecryptedNote>,
    cursor: SubchannelCursor,
}

/// Runs hierarchical discovery: channels → subchannels → notes.
///
/// Each level uses cursor-based pagination. Completed subchannels and
/// channels are marked via completion flags but never pruned from the cursor.
///
/// Channel and subchannel processing is concurrent via [`FuturesUnordered`].
#[instrument(skip_all, fields(recipient = felt_hex(&recipient)))]
pub async fn sync_incoming_state<S: IViews>(
    pool: &S,
    recipient: Felt,
    viewing_key: &SecretFelt,
    mut cursor: DiscoveryCursor,
    cursor_limits: CursorLimits,
    budget: &IoBudget,
) -> Result<SyncIncomingStateResult, DiscoveryError> {
    debug!(
        recipient = felt_hex(&recipient),
        cursor_channels = cursor.channels.len(),
        all_processed = cursor.all_channels_processed(),
        budget = budget.remaining(),
        "incoming sync start"
    );

    // Discover new channels when there are no pending subchannel/note work.
    // On a fresh cursor this is vacuously true; on subsequent calls it fires
    // once all previously discovered channels have been fully processed.
    let new_channels = if cursor.all_channels_processed() {
        discover_incoming_channels_paginated(
            pool,
            recipient,
            viewing_key,
            &mut cursor,
            cursor_limits.max_channels,
            budget,
        )
        .await?
    } else {
        Vec::new()
    };

    debug!(
        new_channels = new_channels.len(),
        cursor_channels = cursor.channels.len(),
        budget = budget.remaining(),
        "incoming channels discovered"
    );
    for channel in &new_channels {
        trace!(sender = felt_hex(&channel.sender_addr), "incoming channel");
    }

    let mut new_subchannels: Vec<IncomingSubchannel> = Vec::new();
    let mut new_notes: Vec<DecryptedNote> = Vec::new();

    // Extract incomplete channels for processing; complete ones stay in
    // the cursor. The client is responsible for pruning complete entries.
    let mut pending_futures: FuturesUnordered<_> = cursor
        .channels
        .extract_if(|_, ch| !ch.is_complete())
        .map(|(sender_addr, ch_cursor)| {
            process_channel(
                pool,
                sender_addr,
                ch_cursor,
                viewing_key,
                cursor_limits.max_subchannels,
                cursor_limits.max_note_log_index,
                budget,
            )
        })
        .collect();

    while let Some(result) = pending_futures.next().await {
        let ProcessChannelResult {
            sender_addr,
            subchannels: channel_subchannels,
            notes: channel_notes,
            cursor: new_cursor,
        } = result?;
        new_subchannels.extend(channel_subchannels);
        new_notes.extend(channel_notes);
        cursor.channels.insert(sender_addr, new_cursor);
    }

    debug!(
        subchannels = new_subchannels.len(),
        notes = new_notes.len(),
        cursor_complete = cursor.is_complete(),
        budget = budget.remaining(),
        "incoming sync done"
    );

    Ok(SyncIncomingStateResult {
        channels: new_channels,
        subchannels: new_subchannels,
        notes: new_notes,
        cursor,
    })
}

/// Processes a single channel: discovers subchannels, then runs note
/// discovery for each subchannel concurrently via [`FuturesUnordered`].
#[instrument(skip_all, fields(sender = felt_hex(&sender_addr)))]
async fn process_channel<S: IViews>(
    pool: &S,
    sender_addr: Felt,
    mut cursor: ChannelCursor,
    viewing_key: &SecretFelt,
    max_cursor_subchannels: usize,
    max_note_log_index: u32,
    budget: &IoBudget,
) -> Result<ProcessChannelResult, DiscoveryError> {
    let channel_key = cursor.channel_key.clone();

    discover_subchannels_paginated(
        pool,
        &channel_key,
        &mut cursor,
        max_cursor_subchannels,
        budget,
    )
    .await?;

    // Extract incomplete subchannels for processing; complete ones stay
    // in the cursor. The client is responsible for pruning complete entries.
    let mut pending_futures: FuturesUnordered<_> = cursor
        .subchannels
        .extract_if(|_, sc| !sc.note_discovery_complete)
        .map(|(token, sc_cursor)| {
            process_subchannel(
                pool,
                &channel_key,
                token,
                sc_cursor,
                viewing_key,
                max_note_log_index,
                budget,
            )
        })
        .collect();

    let mut subchannels: Vec<IncomingSubchannel> = Vec::new();
    let mut notes: Vec<DecryptedNote> = Vec::new();
    while let Some(result) = pending_futures.next().await {
        let ProcessSubchannelResult {
            token,
            notes: new_notes,
            cursor: new_cursor,
        } = result?;
        subchannels.push(IncomingSubchannel { sender_addr, token });
        // Enrich notes with sender and token context (see decrypt_note:
        // sender_addr and token are initialized to Felt::ZERO).
        for mut note in new_notes {
            debug_assert_eq!(note.sender_addr, Felt::ZERO, "sender_addr already set");
            debug_assert_eq!(note.token, Felt::ZERO, "token already set");
            note.sender_addr = sender_addr;
            note.token = token;
            notes.push(note);
        }
        cursor.subchannels.insert(token, new_cursor);
    }

    Ok(ProcessChannelResult {
        sender_addr,
        subchannels,
        notes,
        cursor,
    })
}

/// Processes a single subchannel: discovers notes via pagination.
#[instrument(skip_all, fields(token = felt_hex(&token)))]
async fn process_subchannel<S: IViews>(
    pool: &S,
    channel_key: &SecretFelt,
    token: Felt,
    mut cursor: SubchannelCursor,
    viewing_key: &SecretFelt,
    max_note_log_index: u32,
    budget: &IoBudget,
) -> Result<ProcessSubchannelResult, DiscoveryError> {
    // Haven fork: the held notes the client asks to recheck. Without the
    // budget for them nothing else runs on this page, so the answer never
    // completes without them.
    let recheck = match take_recheck(&mut cursor, budget) {
        Some(Err(())) => {
            return Ok(ProcessSubchannelResult {
                token,
                notes: Vec::new(),
                cursor,
            })
        }
        Some(Ok(indexes)) => Some(indexes),
        None => None,
    };
    let spent = async {
        match &recheck {
            Some(indexes) => spent_among(pool, channel_key, token, indexes, viewing_key)
                .await
                .map(Some),
            None => Ok(None),
        }
    };

    if cursor.note_discovery_complete {
        if let Some(spent) = spent.await? {
            cursor.spent_indexes = Some(spent);
        }
        return Ok(ProcessSubchannelResult {
            token,
            notes: Vec::new(),
            cursor,
        });
    }

    // The recheck and the scan run side by side: one round trip, not two.
    let scan = discover_notes_paginated(
        pool,
        channel_key,
        token,
        &mut cursor,
        viewing_key,
        max_note_log_index,
        budget,
    );
    let (spent, notes) = futures::future::try_join(spent, scan).await?;
    if let Some(spent) = spent {
        cursor.spent_indexes = Some(spent);
    }

    Ok(ProcessSubchannelResult {
        token,
        notes,
        cursor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::last_note_index::boundary_budget;
    use crate::discovery::{COST_CHANNEL_INFO, COST_NUM_CHANNELS, COST_SUBCHANNEL_INFO};
    use crate::storage_backend::MockBackend;
    use crate::test_fixtures::load_devnet_fixture;

    /// Exercises `sync_incoming_state` with precise budget control, verifying
    /// each pagination step via cursor state: channel count fetch, channel
    /// discovery, subchannel discovery, subchannel sentinel, note discovery,
    /// note sentinel.
    ///
    /// Recipient: Bob — 1 incoming channel (from Alice), 1 subchannel (STRK),
    /// 1 note.
    ///
    /// | Step | Budget | What happens                                      |
    /// |------|--------|---------------------------------------------------|
    /// | 1    | 1      | Channel count fetch                               |
    /// | 2    | 3      | Channel 0 discovered                              |
    /// | 3    | 2      | Subchannel 0 (STRK) discovered                    |
    /// | 4    | 2      | Subchannel sentinel → total cached                |
    /// | 5    | 61     | Atomic boundary finding + note scan → all done    |
    #[tokio::test]
    async fn test_sync_incoming_state_step_by_step_pagination() {
        let f = load_devnet_fixture();
        let backend = MockBackend::new(f.slots);
        let recipient = f.constants.bob_address;
        let viewing_key = &f.constants.bob_viewing_key;

        // Step 1: budget = COST_NUM_CHANNELS (1)
        // Fetches total_n_channels = 1. No budget left for channel discovery.
        let budget = IoBudget::new(COST_NUM_CHANNELS);
        let cursor = DiscoveryCursor::default();
        let out = sync_incoming_state(
            &backend,
            recipient,
            viewing_key,
            cursor,
            CursorLimits {
                max_channels: 1024,
                max_subchannels: 1024,
                ..Default::default()
            },
            &budget,
        )
        .await
        .unwrap();

        assert_eq!(out.cursor.total_n_channels, Some(1), "step 1: total cached");
        assert_eq!(
            out.cursor.last_channel_index, None,
            "step 1: no channel discovered yet"
        );

        // Step 2: budget = COST_CHANNEL_INFO (3)
        // Count is cached. Discovers channel 0. Budget=0, subchannel discovery
        // fails (needs COST_SUBCHANNEL_INFO=2).
        let budget = IoBudget::new(COST_CHANNEL_INFO);
        let out = sync_incoming_state(
            &backend,
            recipient,
            viewing_key,
            out.cursor,
            CursorLimits {
                max_channels: 1024,
                max_subchannels: 1024,
                ..Default::default()
            },
            &budget,
        )
        .await
        .unwrap();

        assert_eq!(
            out.cursor.last_channel_index,
            Some(0),
            "step 2: channel 0 discovered"
        );
        assert_eq!(out.cursor.channels.len(), 1, "step 2: 1 channel in cursor");
        let sender_addr = f.constants.alice_address;
        assert!(
            out.cursor.channels.contains_key(&sender_addr),
            "step 2: cursor keyed by sender (Alice)"
        );

        // Step 3: budget = COST_SUBCHANNEL_INFO (2)
        // Channel discovery skipped (cursor.channels non-empty). Discovers
        // subchannel 0 (STRK). Can't check sentinel (needs another
        // COST_SUBCHANNEL_INFO).
        let budget = IoBudget::new(COST_SUBCHANNEL_INFO);
        let out = sync_incoming_state(
            &backend,
            recipient,
            viewing_key,
            out.cursor,
            CursorLimits {
                max_channels: 1024,
                max_subchannels: 1024,
                ..Default::default()
            },
            &budget,
        )
        .await
        .unwrap();

        assert!(
            out.cursor.channels.contains_key(&sender_addr),
            "step 3: channel still in cursor (not fully done)"
        );
        assert_eq!(
            out.cursor.channels[&sender_addr].subchannels.len(),
            1,
            "step 3: 1 subchannel found"
        );
        let subchannel_token = *out.cursor.channels[&sender_addr]
            .subchannels
            .keys()
            .next()
            .unwrap();
        assert_eq!(
            subchannel_token, f.constants.strk_token,
            "step 3: subchannel is STRK"
        );

        // Step 4: budget = COST_SUBCHANNEL_INFO (2)
        // Channel discovery skipped (cursor.channels non-empty). Reads
        // subchannel index 1 → sentinel (salt=0). Budget=0, note discovery
        // fails (needs boundary_budget(30)=61 for atomic boundary finding).
        let budget = IoBudget::new(COST_SUBCHANNEL_INFO);
        let out = sync_incoming_state(
            &backend,
            recipient,
            viewing_key,
            out.cursor,
            CursorLimits {
                max_channels: 1024,
                max_subchannels: 1024,
                ..Default::default()
            },
            &budget,
        )
        .await
        .unwrap();

        assert!(
            out.cursor.channels.contains_key(&sender_addr),
            "step 4: channel still in cursor (notes pending)"
        );
        assert!(
            out.cursor.channels[&sender_addr]
                .subchannels
                .contains_key(&subchannel_token),
            "step 4: subchannel still in cursor (notes not started)"
        );

        // Step 5: Subchannels skipped (total cached). Notes discovery:
        // Atomic boundary finding: consumes boundary_budget(30) = 61 upfront.
        // Probe: hit at 0, miss at 1 (adjacent). No bisection. Reclaim 30.
        // Net boundary cost = 31. Scan: 1 note (spent), net cost = 1. Total = 32.
        let budget = IoBudget::new(boundary_budget(30));
        let out = sync_incoming_state(
            &backend,
            recipient,
            viewing_key,
            out.cursor,
            CursorLimits {
                max_channels: 1024,
                max_subchannels: 1024,
                ..Default::default()
            },
            &budget,
        )
        .await
        .unwrap();

        assert!(out.cursor.is_complete(), "step 5: all discovery complete");
        assert_eq!(
            out.notes.len(),
            0,
            "step 5: note discovered but spent (filtered out)"
        );
    }

    /// Haven fork: a resumed subchannel cursor with `recheck_indexes` gets
    /// back which of them are spent, read by the service in one batch, and
    /// the scan still runs from where the cursor stands.
    mod recheck {
        use super::super::*;
        use crate::privacy_pool::hashes::{compute_note_id, compute_nullifier};
        use crate::privacy_pool::storage_slots;
        use crate::storage_backend::MockBackend;

        const TK: Felt = Felt::from_hex_unchecked("0x67890");

        fn keys() -> (SecretFelt, SecretFelt) {
            (
                SecretFelt::new(Felt::from_hex_unchecked("0x12345")),
                SecretFelt::new(Felt::from_hex_unchecked("0xabc")),
            )
        }

        /// Notes at `0..count`; the ones in `spent` have their nullifier.
        fn pool(count: u64, spent: &[u64]) -> MockBackend {
            let (channel_key, viewing_key) = keys();
            let mut backend = MockBackend::empty();
            for i in 0..count {
                let id = compute_note_id(&channel_key, TK, i);
                backend.insert(storage_slots::notes(id), Felt::from(1000u64 + i));
            }
            for &i in spent {
                let nul = compute_nullifier(&channel_key, TK, i, &viewing_key);
                backend.insert(storage_slots::nullifiers(nul), Felt::ONE);
            }
            backend
        }

        async fn run(
            backend: &MockBackend,
            cursor: SubchannelCursor,
            budget: &IoBudget,
        ) -> ProcessSubchannelResult {
            let (channel_key, viewing_key) = keys();
            process_subchannel(backend, &channel_key, TK, cursor, &viewing_key, 30, budget)
                .await
                .unwrap()
        }

        #[tokio::test]
        async fn answers_which_held_notes_are_spent_and_reads_on() {
            // Held: 1, 3, 4 (read up to 5). Since: 3 spent, notes 5 and 6 written.
            let backend = pool(7, &[0, 2, 3]);
            let cursor = SubchannelCursor {
                last_note_index: Some(4),
                total_n_notes: Some(5),
                recheck_indexes: Some(vec![4, 1, 3, 3]),
                ..Default::default()
            };
            let result = run(&backend, cursor, &IoBudget::new(1000)).await;

            assert_eq!(result.cursor.spent_indexes, Some(vec![3]));
            assert_eq!(result.cursor.recheck_indexes, None);
            let found: Vec<u64> = result.notes.iter().map(|n| n.index).collect();
            assert_eq!(found, vec![5, 6], "only the notes past the floor");
            assert_eq!(result.cursor.total_n_notes, Some(7));
            assert!(result.cursor.note_discovery_complete);
        }

        #[tokio::test]
        async fn answers_an_empty_list_when_nothing_held_was_spent() {
            let backend = pool(3, &[]);
            let cursor = SubchannelCursor {
                last_note_index: Some(2),
                total_n_notes: Some(3),
                recheck_indexes: Some(vec![0, 1, 2]),
                ..Default::default()
            };
            let result = run(&backend, cursor, &IoBudget::new(1000)).await;
            assert_eq!(result.cursor.spent_indexes, Some(vec![]));
            assert!(result.notes.is_empty());
        }

        #[tokio::test]
        async fn without_the_field_answers_as_before() {
            let backend = pool(3, &[1]);
            let cursor = SubchannelCursor {
                last_note_index: Some(0),
                ..Default::default()
            };
            let result = run(&backend, cursor, &IoBudget::new(1000)).await;
            assert_eq!(result.cursor.spent_indexes, None);
            let found: Vec<u64> = result.notes.iter().map(|n| n.index).collect();
            assert_eq!(found, vec![2]);
        }

        #[tokio::test]
        async fn a_budget_short_of_the_recheck_leaves_it_for_the_next_page() {
            let backend = pool(3, &[]);
            let cursor = SubchannelCursor {
                last_note_index: Some(2),
                total_n_notes: Some(3),
                recheck_indexes: Some(vec![0, 1, 2]),
                ..Default::default()
            };
            let result = run(&backend, cursor, &IoBudget::new(2)).await;
            assert_eq!(result.cursor.recheck_indexes, Some(vec![0, 1, 2]));
            assert_eq!(result.cursor.spent_indexes, None);
            assert!(!result.cursor.note_discovery_complete);
        }

        /// The smallest budget the service runs with covers the largest
        /// recheck a cursor may carry, so it is never put off page after page.
        #[tokio::test]
        async fn the_minimum_budget_covers_the_largest_recheck() {
            use crate::discovery::{min_server_budget, notes::MAX_RECHECK_INDEXES};
            let count = MAX_RECHECK_INDEXES as u64;
            let backend = pool(count, &[7]);
            let cursor = SubchannelCursor {
                last_note_index: Some(count - 1),
                total_n_notes: Some(count),
                recheck_indexes: Some((0..count).collect()),
                ..Default::default()
            };
            let budget = IoBudget::new(min_server_budget(30));
            let result = run(&backend, cursor, &budget).await;
            assert_eq!(result.cursor.recheck_indexes, None, "not put off");
            assert_eq!(result.cursor.spent_indexes, Some(vec![7]));
        }

        #[tokio::test]
        async fn rechecks_a_subchannel_already_complete() {
            let backend = pool(2, &[0]);
            let cursor = SubchannelCursor {
                note_discovery_complete: true,
                last_note_index: Some(1),
                total_n_notes: Some(2),
                recheck_indexes: Some(vec![0, 1]),
                ..Default::default()
            };
            let result = run(&backend, cursor, &IoBudget::new(1000)).await;
            assert_eq!(result.cursor.spent_indexes, Some(vec![0]));
        }

        #[test]
        fn the_fields_are_optional_on_the_wire() {
            let old: SubchannelCursor =
                serde_json::from_str(r#"{"last_note_index":4,"total_n_notes":5}"#).unwrap();
            assert_eq!(old.recheck_indexes, None);
            let out = serde_json::to_string(&old).unwrap();
            assert!(!out.contains("recheck") && !out.contains("spent"));
        }
    }
}
