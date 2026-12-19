//! Haven fork (HVN-874): how `RpcBackend` treats a node that does not have the
//! block a read names yet.
//!
//! Alchemy load-balances: the head comes from one node, the reads pinned to its
//! hash may land on another that has not imported that block yet, which answers
//! HTTP 200 with JSON-RPC error 24 (`BlockNotFound`). Measured 18/12/2026: the
//! same read 0.23 s later finds the block. The mock nodes answer that way for a
//! given number of items, then serve them.
//!
//! ## Running tests
//!
//! ```sh
//! cargo test -p discovery-service --test test_rpc_block_not_found
//! ```

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use discovery_core::events_backend::RawEventAccess;
use discovery_core::storage_backend::{RawStorageAccess, StorageBackend};
use discovery_service::api::types::{error_codes, storage_error_to_response};
use discovery_service::config::RpcConfig;
use discovery_service::rpc_backend::{RpcBackend, RpcSnapshot};
use serde_json::{json, Value};
use starknet_core::types::{BlockId, BlockTag, Felt};
use tokio::net::TcpListener;

const CONTRACT_ADDRESS: Felt = Felt::from_hex_unchecked("0x1234");

/// The waits before the two retries are 250 ms and 500 ms, plus jitter.
const FIRST_RETRY_WAIT: Duration = Duration::from_millis(250);

/// One mock endpoint: answers `starknet_getStorageAt` (single or batched, the
/// value echoes the key) and `starknet_getEvents` (one page, an event every 50
/// blocks).
#[derive(Default)]
struct Node {
    /// How many of the next items to answer with `BlockNotFound`.
    missing: AtomicUsize,
    /// Answer the item with this 1-based arrival number with `BlockNotFound`
    /// (0 = none).
    missing_item: AtomicUsize,
    /// Every item answered, in arrival order.
    items: AtomicUsize,
    /// Round trips received.
    round_trips: AtomicUsize,
}

fn block_not_found(id: &Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": 24, "message": "Block not found" } })
}

fn answer(node: &Node, call: &Value) -> Value {
    let id = call.get("id").cloned().unwrap_or(Value::Null);
    let n = node.items.fetch_add(1, Ordering::SeqCst) + 1;
    if n == node.missing_item.load(Ordering::SeqCst) {
        return block_not_found(&id);
    }
    if node
        .missing
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        return block_not_found(&id);
    }
    match call["method"].as_str() {
        Some("starknet_getStorageAt") => {
            json!({ "jsonrpc": "2.0", "id": id, "result": call["params"]["key"] })
        }
        Some("starknet_getEvents") => {
            let filter = &call["params"]["filter"];
            let from = filter["from_block"]["block_number"].as_u64().unwrap();
            let to = filter["to_block"]["block_number"].as_u64().unwrap();
            let events: Vec<Value> = (from..=to)
                .filter(|block| block % 50 == 0)
                .map(|block| {
                    json!({
                        "from_address": "0x1234", "keys": ["0x1"], "data": [],
                        "block_hash": format!("{block:#x}"), "block_number": block,
                        "transaction_hash": format!("{:#x}", block + 1),
                        "transaction_index": 0, "event_index": 0,
                    })
                })
                .collect();
            json!({ "jsonrpc": "2.0", "id": id, "result": { "events": events } })
        }
        other => panic!("mock node does not serve {other:?}"),
    }
}

async fn handle(State(node): State<Arc<Node>>, Json(body): Json<Value>) -> Json<Value> {
    node.round_trips.fetch_add(1, Ordering::SeqCst);
    let reply = match &body {
        Value::Array(calls) => Value::Array(calls.iter().map(|c| answer(&node, c)).collect()),
        call => answer(&node, call),
    };
    Json(reply)
}

async fn spawn_node() -> (String, Arc<Node>) {
    let node = Arc::new(Node::default());
    let router = Router::new()
        .route("/", post(handle))
        .with_state(Arc::clone(&node));
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, node)
}

/// A snapshot pinned to block 1 by number, so building it takes no round trip.
async fn snapshot(url: String) -> RpcSnapshot {
    RpcBackend::new(RpcConfig {
        url,
        max_concurrent_requests: 4,
        max_idle_per_host: 64,
        max_batch_size: 100,
        event_segment_blocks: 0,
        ..Default::default()
    })
    .expect("backend")
    .snapshot(CONTRACT_ADDRESS, Some(BlockId::Number(1)))
    .await
    .expect("snapshot")
}

fn slots(n: u64) -> Vec<Felt> {
    (1..=n).map(Felt::from).collect()
}

fn round_trips(node: &Node) -> usize {
    node.round_trips.load(Ordering::SeqCst)
}

#[tokio::test]
async fn a_read_the_node_has_no_block_for_once_is_read_again_and_answers() {
    let (url, node) = spawn_node().await;
    node.missing.store(1, Ordering::SeqCst);
    let snapshot = snapshot(url).await;

    let started = Instant::now();
    let value = snapshot.read_slot(Felt::from(7u64)).await.expect("read");

    assert_eq!(value, Felt::from(7u64));
    assert_eq!(round_trips(&node), 2);
    assert!(
        started.elapsed() >= FIRST_RETRY_WAIT,
        "the node gets time to import the block: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_read_still_missing_its_block_after_three_tries_is_the_same_503() {
    let (url, node) = spawn_node().await;
    node.missing.store(usize::MAX, Ordering::SeqCst);
    let snapshot = snapshot(url).await;

    let error = snapshot.read_slots(slots(10)).await.unwrap_err();

    assert_eq!(round_trips(&node), 3, "bounded: the read and two retries");
    assert!(
        !error.to_string().contains("http://"),
        "no URL in the error: {error}"
    );
    let (status, response) = storage_error_to_response(error);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.error.code, error_codes::STORAGE_ERROR);
}

#[tokio::test]
async fn only_the_item_of_a_batch_that_missed_its_block_goes_out_again() {
    let (url, node) = spawn_node().await;
    node.missing_item.store(37, Ordering::SeqCst);
    let snapshot = snapshot(url).await;

    let values = snapshot.read_slots(slots(100)).await.expect("read");

    assert_eq!(values, slots(100), "every value in its place");
    assert_eq!(round_trips(&node), 2);
    assert_eq!(
        node.items.load(Ordering::SeqCst),
        101,
        "100 + the one missed"
    );
}

#[tokio::test]
async fn a_read_the_node_answers_at_once_does_not_wait() {
    let (url, node) = spawn_node().await;
    let snapshot = snapshot(url).await;

    let started = Instant::now();
    let values = snapshot.read_slots(slots(100)).await.expect("read");

    assert_eq!(values, slots(100));
    assert_eq!(round_trips(&node), 1);
    assert!(
        started.elapsed() < FIRST_RETRY_WAIT,
        "no retry wait without a BlockNotFound: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn an_event_scan_that_missed_its_block_is_read_again() {
    let (url, node) = spawn_node().await;
    node.missing.store(1, Ordering::SeqCst);
    let snapshot = snapshot(url).await;

    let events = snapshot
        .get_events(&[vec![Felt::ONE]], BlockId::Number(0), BlockId::Number(199))
        .await
        .expect("events");

    assert_eq!(events.len(), 4);
    assert_eq!(round_trips(&node), 2);
}

/// A tag names no block in particular, so a `BlockNotFound` against it is not
/// the lag of one node behind another and is answered as is.
#[tokio::test]
async fn a_read_by_tag_is_not_read_again() {
    let (url, node) = spawn_node().await;
    node.missing.store(1, Ordering::SeqCst);
    let snapshot = snapshot(url).await;

    let latest = BlockId::Tag(BlockTag::Latest);
    snapshot
        .get_events(&[vec![Felt::ONE]], latest, latest)
        .await
        .unwrap_err();

    assert_eq!(round_trips(&node), 1);
}
