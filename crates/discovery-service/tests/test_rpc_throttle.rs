//! Haven fork: how `RpcBackend` treats a throttling provider and a list of
//! several endpoints (several Alchemy keys).
//!
//! The mock nodes throttle the way Alchemy does (measured 16/12/2026): HTTP 200
//! with a JSON-RPC error `{"code": 429, "message": "Your app has exceeded its
//! compute units per second capacity..."}` on each throttled item of a batch,
//! and on a single call.
//!
//! ## Running tests
//!
//! ```sh
//! cargo test -p discovery-service --test test_rpc_throttle
//! ```

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use discovery_core::events_backend::RawEventAccess;
use discovery_core::storage_backend::{RawStorageAccess, StorageBackend};
use discovery_service::config::RpcConfig;
use discovery_service::rpc_backend::{RpcBackend, RpcSnapshot};
use serde_json::{json, Value};
use starknet_core::types::{BlockId, Felt};
use tokio::net::TcpListener;

const CONTRACT_ADDRESS: Felt = Felt::from_hex_unchecked("0x1234");
const SEGMENT_BLOCKS: u64 = 100;
const THROTTLED: &str = "Your app has exceeded its compute units per second capacity.";

/// One mock endpoint: answers `starknet_getStorageAt` (single or batched, the
/// value echoes the key) and `starknet_getEvents` (paged by `SEGMENT_BLOCKS`,
/// token = next block). `throttle` says how many of the next items to throttle.
#[derive(Default)]
struct Node {
    throttle: AtomicUsize,
    /// Throttle the item with this 1-based arrival number (0 = none).
    throttle_item: AtomicUsize,
    /// Every item answered (throttled or not), in arrival order.
    items: AtomicUsize,
    /// Round trips received.
    round_trips: AtomicUsize,
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
    /// `(from, continued)` of every getEvents call.
    event_calls: Mutex<Vec<(u64, bool)>>,
    delay_ms: AtomicUsize,
}

fn throttled(id: &Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": 429, "message": THROTTLED } })
}

fn answer(node: &Node, call: &Value) -> Value {
    let id = call.get("id").cloned().unwrap_or(Value::Null);
    let n = node.items.fetch_add(1, Ordering::SeqCst) + 1;
    if n == node.throttle_item.load(Ordering::SeqCst) {
        return throttled(&id);
    }
    if node
        .throttle
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        return throttled(&id);
    }
    match call["method"].as_str() {
        Some("starknet_getStorageAt") => {
            json!({ "jsonrpc": "2.0", "id": id, "result": call["params"]["key"] })
        }
        Some("starknet_getEvents") => {
            let filter = &call["params"]["filter"];
            let from = filter["from_block"]["block_number"].as_u64().unwrap();
            let to = filter["to_block"]["block_number"].as_u64().unwrap();
            let token = filter.get("continuation_token").and_then(Value::as_str);
            let start = token.map_or(from, |t| t.parse().unwrap());
            node.event_calls
                .lock()
                .unwrap()
                .push((start, token.is_some()));
            let end = to.min(start + SEGMENT_BLOCKS - 1);
            let events: Vec<Value> = (start..=end)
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
            let mut chunk = json!({ "events": events });
            if end < to {
                chunk["continuation_token"] = json!((end + 1).to_string());
            }
            json!({ "jsonrpc": "2.0", "id": id, "result": chunk })
        }
        other => panic!("mock node does not serve {other:?}"),
    }
}

async fn handle(State(node): State<Arc<Node>>, Json(body): Json<Value>) -> Json<Value> {
    node.round_trips.fetch_add(1, Ordering::SeqCst);
    let now = node.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    node.peak_in_flight.fetch_max(now, Ordering::SeqCst);
    let delay = node.delay_ms.load(Ordering::SeqCst) as u64;
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    let reply = match &body {
        Value::Array(calls) => Value::Array(calls.iter().map(|c| answer(&node, c)).collect()),
        call => answer(&node, call),
    };
    node.in_flight.fetch_sub(1, Ordering::SeqCst);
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

async fn snapshot(urls: &[String], max_concurrent_requests: usize) -> RpcSnapshot {
    RpcBackend::new(RpcConfig {
        url: urls.join(","),
        max_concurrent_requests,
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

#[tokio::test]
async fn a_throttled_single_call_is_retried_and_succeeds() {
    let (url, node) = spawn_node().await;
    node.throttle.store(1, Ordering::SeqCst);
    let snapshot = snapshot(&[url], 4).await;

    let value = snapshot.read_slot(Felt::from(7u64)).await.expect("read");

    assert_eq!(value, Felt::from(7u64));
    assert_eq!(node.round_trips.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn only_the_throttled_items_of_a_batch_go_out_again() {
    let (url, node) = spawn_node().await;
    node.throttle.store(30, Ordering::SeqCst);
    let snapshot = snapshot(&[url], 4).await;

    let values = snapshot.read_slots(slots(100)).await.expect("read");

    assert_eq!(values, slots(100), "every value in its place");
    assert_eq!(node.round_trips.load(Ordering::SeqCst), 2);
    assert_eq!(
        node.items.load(Ordering::SeqCst),
        130,
        "100 + the 30 throttled"
    );
}

#[tokio::test]
async fn a_read_still_throttled_after_three_attempts_fails() {
    let (url, node) = spawn_node().await;
    node.throttle.store(usize::MAX, Ordering::SeqCst);
    let snapshot = snapshot(&[url], 4).await;

    let error = snapshot.read_slots(slots(10)).await.unwrap_err();

    assert_eq!(node.round_trips.load(Ordering::SeqCst), 3, "bounded");
    assert!(
        !error.to_string().contains("http://"),
        "no URL in the error: {error}"
    );
}

#[tokio::test]
async fn a_throttled_request_moves_to_the_next_key() {
    let (first, first_node) = spawn_node().await;
    let (second, second_node) = spawn_node().await;
    // Both keys throttle the whole batch once.
    first_node.throttle.store(100, Ordering::SeqCst);
    second_node.throttle.store(100, Ordering::SeqCst);
    let snapshot = snapshot(&[first, second], 4).await;

    let values = snapshot.read_slots(slots(100)).await.expect("read");

    assert_eq!(values, slots(100));
    // Attempt 1 on the first key, attempt 2 on the second (no wait), attempt 3
    // back on the first after a backoff, answered.
    let trips = |node: &Node| node.round_trips.load(Ordering::SeqCst);
    assert_eq!(trips(&first_node), 2);
    assert_eq!(trips(&second_node), 1);
}

#[tokio::test]
async fn requests_spread_over_the_keys_up_to_the_sum_of_their_limits() {
    let (first, first_node) = spawn_node().await;
    let (second, second_node) = spawn_node().await;
    first_node.delay_ms.store(200, Ordering::SeqCst);
    second_node.delay_ms.store(200, Ordering::SeqCst);
    let snapshot = snapshot(&[first, second], 3).await;

    // 12 batches of 100 at once; 3 per key in flight at most.
    snapshot.read_slots(slots(1200)).await.expect("read");

    let peak = |node: &Node| node.peak_in_flight.load(Ordering::SeqCst);
    assert_eq!(peak(&first_node), 3);
    assert_eq!(peak(&second_node), 3);
    let trips = |node: &Node| node.round_trips.load(Ordering::SeqCst);
    assert_eq!(trips(&first_node) + trips(&second_node), 12);
    assert!(
        trips(&first_node) >= 4 && trips(&second_node) >= 4,
        "spread"
    );
}

#[tokio::test]
async fn a_get_events_scan_stays_on_the_key_it_started_on() {
    let (first, first_node) = spawn_node().await;
    let (second, second_node) = spawn_node().await;
    // A fresh backend starts on the first key. Its second page is throttled
    // once: the retry must stay there, the token means nothing on the second.
    first_node.throttle_item.store(2, Ordering::SeqCst);
    let snapshot = snapshot(&[first, second], 4).await;

    let events = snapshot
        .get_events(&[vec![Felt::ONE]], BlockId::Number(0), BlockId::Number(299))
        .await
        .expect("events");

    assert_eq!(events.len(), 6);
    assert_eq!(
        *first_node.event_calls.lock().unwrap(),
        vec![(0, false), (100, true), (200, true)],
        "every page answered by the first key"
    );
    assert_eq!(
        first_node.round_trips.load(Ordering::SeqCst),
        4,
        "page 2 twice"
    );
    assert_eq!(second_node.round_trips.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_throttled_first_page_may_move_and_the_scan_follows_it() {
    let (first, first_node) = spawn_node().await;
    let (second, second_node) = spawn_node().await;
    first_node.throttle_item.store(1, Ordering::SeqCst);
    let snapshot = snapshot(&[first, second], 4).await;

    let events = snapshot
        .get_events(&[vec![Felt::ONE]], BlockId::Number(0), BlockId::Number(299))
        .await
        .expect("events");

    assert_eq!(events.len(), 6);
    assert!(first_node.event_calls.lock().unwrap().is_empty());
    assert_eq!(
        *second_node.event_calls.lock().unwrap(),
        vec![(0, false), (100, true), (200, true)],
        "the scan moved before its first token, then stayed"
    );
}
