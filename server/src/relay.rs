// ZeroDrop Server - WebSocket Relay
//
// Historically this was a pure "dumb broadcast" relay. As of v0.6 it does the
// minimum parsing needed to route direct messages to a single recipient
// instead of fanning every DM out to all clients (O(N) -> O(1) bandwidth).
//
// Privacy note: routing means the relay now learns *recipient* and *sender*
// usernames for DMs (the social graph), a deliberate trade-off documented in
// docs/user/SECURITY.md. Message *content* remains opaque ciphertext — the
// server still cannot read it. Frames addressed to one person (DMs, including
// their typing indicators and reactions) are dropped if that person is not
// connected; broadcasting them would show everyone who is messaging whom.
// Everything else (group, global, key-exchange broadcasts) is broadcast.

use axum::extract::ws::{Message, WebSocket};
use futures::{stream::StreamExt, SinkExt};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

/// Unique identifier for each connected client
pub type ClientId = usize;

/// Maximum number of simultaneously connected clients.
/// Caps file-descriptor and memory growth from a connection flood.
pub const DEFAULT_MAX_CLIENTS: usize = 10_000;

/// Per-client outbound buffer (messages). A bounded buffer turns a slow or
/// malicious reader into a *dropped client* rather than unbounded memory growth:
/// once this fills, send paths evict the client instead of queueing forever.
pub const DEFAULT_CHANNEL_CAPACITY: usize = 256;

/// Largest inbound text frame we accept (bytes). Chat ciphertext is tiny; this
/// is a generous ceiling that lets us drop and log oversized frames rather than
/// relaying them.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// Close a connection that has sent nothing for this long. Live clients answer
/// our 30-second pings, so silence means the connection died without closing
/// (for example, a laptop went to sleep).
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Minimal view of the wire message needed for routing. All fields are optional
/// / defaulted so a malformed or unexpected payload never fails to parse — it
/// just falls back to broadcast. Mirrors the client's `WireMessage`
/// (client/src/app.rs); only the routing-relevant fields are read here.
#[derive(Debug, Deserialize)]
struct Envelope {
    #[serde(rename = "type", default)]
    msg_type: String,
    #[serde(default)]
    channel: String,
    #[serde(default)]
    recipient: Option<String>,
    #[serde(default)]
    meta: EnvelopeMeta,
    /// Sender-generated message UUID. When present on a unicast DM, the relay
    /// sends an ACK back to the sender confirming the frame reached the
    /// recipient's outbound channel.
    #[serde(default)]
    message_id: Option<String>,
}

impl Envelope {
    /// The one user this frame is for, or `None` if it should be broadcast.
    ///
    /// Clients up to v0.7.1 omit `recipient` on DM typing indicators and
    /// reactions, so for `dm:a:b` channels it falls back to the participant who
    /// is not the sender. An unusable DM channel yields an empty name, which
    /// never matches a client, so the frame is dropped instead of broadcast.
    fn direct_recipient(&self) -> Option<&str> {
        if self.channel.starts_with("group:") {
            return None;
        }
        if let Some(recipient) = self.recipient.as_deref() {
            return Some(recipient);
        }
        let participants = self.channel.strip_prefix("dm:")?;
        Some(match participants.split_once(':') {
            Some((a, b)) if a == self.meta.sender => b,
            Some((a, b)) if b == self.meta.sender => a,
            _ => "",
        })
    }
}

#[derive(Debug, Default, Deserialize)]
struct EnvelopeMeta {
    #[serde(default)]
    sender: String,
}

/// Per-connection state held in the registry.
struct ClientHandle {
    tx: mpsc::Sender<Arc<str>>,
    /// Username claimed in this client's AUTH message, if any. `Registry::names`
    /// decides who owns a name; a client may be waiting for one still in use.
    username: Option<String>,
    /// Real client IP (from `util::real_ip`), stored for pruning `auth_rate` on disconnect.
    from_ip: IpAddr,
}

/// All shared, lock-protected relay state. Keeping the client table and the
/// username index behind a single lock avoids any lock-ordering hazard.
#[derive(Default)]
struct Registry {
    /// client id -> connection handle
    clients: HashMap<ClientId, ClientHandle>,
    /// username -> client id (for O(1) DM routing)
    names: HashMap<String, ClientId>,
}

impl Registry {
    /// Remove clients and tell the remaining ones which users have left.
    ///
    /// Runs under the registry lock, so a "left" notice can never overtake the
    /// AUTH of the same user reconnecting. Clients too slow to take the notice
    /// are removed as well.
    fn disconnect(&mut self, ids: &[ClientId]) {
        let mut pending = ids.to_vec();
        while let Some(id) = pending.pop() {
            let Some(handle) = self.clients.remove(&id) else {
                continue;
            };
            debug!("Removed client {}", id);
            let Some(name) = handle.username else {
                continue;
            };
            if !self.release_name(id, &name) {
                continue;
            }
            let notice = left_notice(&name);
            for (&other, handle) in &self.clients {
                if handle.tx.try_send(Arc::clone(&notice)).is_err() {
                    pending.push(other);
                }
            }
        }
    }

    /// Give up `name` if `id` owns it. The longest-connected other client that
    /// claimed it takes over: typically the same user, who reconnected before
    /// the relay noticed their old connection had died.
    ///
    /// Returns `true` if nobody holds the name any more, i.e. the user left.
    fn release_name(&mut self, id: ClientId, name: &str) -> bool {
        if self.names.get(name) != Some(&id) {
            return false;
        }
        let next = self
            .clients
            .iter()
            .filter(|(other, handle)| **other != id && handle.username.as_deref() == Some(name))
            .map(|(&other, _)| other)
            .min();
        match next {
            Some(next) => {
                self.names.insert(name.to_string(), next);
                false
            }
            None => {
                self.names.remove(name);
                true
            }
        }
    }
}

/// Relay-generated notice that `username` has disconnected.
fn left_notice(username: &str) -> Arc<str> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    serde_json::json!({
        "type": "SYS",
        "payload": "left",
        "channel": "global",
        "meta": { "sender": username, "timestamp": timestamp },
    })
    .to_string()
    .into()
}

/// Shared state for the relay server
#[derive(Clone)]
pub struct RelayState {
    registry: Arc<RwLock<Registry>>,
    /// Monotonic counter for unique client IDs.
    next_client_id: Arc<AtomicUsize>,
    /// Upper bound on concurrent clients (see [`DEFAULT_MAX_CLIENTS`]).
    max_clients: usize,
    /// Per-client outbound buffer size (see [`DEFAULT_CHANNEL_CAPACITY`]).
    channel_capacity: usize,
    /// Per-IP AUTH rate tracking: IP → (count, window_start).
    /// Sliding 60-second window; see `check_and_record_auth`.
    auth_rate: Arc<Mutex<HashMap<IpAddr, (u32, Instant)>>>,
}

impl RelayState {
    /// Create a new relay state with production defaults.
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_CLIENTS, DEFAULT_CHANNEL_CAPACITY)
    }

    /// Create a relay state with explicit limits (used by tests).
    pub fn with_limits(max_clients: usize, channel_capacity: usize) -> Self {
        Self {
            registry: Arc::new(RwLock::new(Registry::default())),
            next_client_id: Arc::new(AtomicUsize::new(0)),
            max_clients,
            channel_capacity,
            auth_rate: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns `true` if this AUTH message is within the rate limit for `ip`,
    /// `false` if it should be silently dropped.
    /// Limit: 60 AUTH messages per IP per 60-second sliding window.
    pub fn check_and_record_auth(&self, ip: IpAddr) -> bool {
        self.check_and_record_auth_with(ip, 60, Duration::from_secs(60))
    }

    /// Parameterised version used by tests to avoid real-time delays.
    fn check_and_record_auth_with(&self, ip: IpAddr, limit: u32, window: Duration) -> bool {
        let mut map = self.auth_rate.lock().unwrap();
        let now = Instant::now();
        let entry = map.entry(ip).or_insert((0u32, now));
        if now.duration_since(entry.1) >= window {
            *entry = (1u32, now);
            return true;
        }
        if entry.0 >= limit {
            return false;
        }
        entry.0 += 1;
        true
    }

    /// Get the next available client ID (lock-free).
    fn next_id(&self) -> ClientId {
        self.next_client_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Register a new client and return their ID and receiver.
    /// Returns `None` if the server is at capacity, so the caller can reject the
    /// connection. The capacity check and insert happen under a single write
    /// lock so they are atomic.
    async fn try_register_client(
        &self,
        from_ip: IpAddr,
    ) -> Option<(ClientId, mpsc::Receiver<Arc<str>>)> {
        let (tx, rx) = mpsc::channel(self.channel_capacity);

        let mut reg = self.registry.write().await;
        if reg.clients.len() >= self.max_clients {
            warn!(
                "Connection rejected: at capacity ({} clients)",
                self.max_clients
            );
            return None;
        }

        let id = self.next_id();
        reg.clients.insert(
            id,
            ClientHandle {
                tx,
                username: None,
                from_ip,
            },
        );
        info!("Client {} connected. Total clients: {}", id, reg.clients.len());

        Some((id, rx))
    }

    /// Unregister a client, announcing its departure to the others.
    async fn unregister_client(&self, id: ClientId) {
        // Acquire registry lock, clean up name index, then release before
        // touching auth_rate (consistent lock-acquisition order avoids deadlocks).
        let from_ip = {
            let mut reg = self.registry.write().await;
            let from_ip = reg.clients.get(&id).map(|handle| handle.from_ip);
            reg.disconnect(&[id]);
            info!("Client {} disconnected. Total clients: {}", id, reg.clients.len());
            from_ip
        };
        if let Some(ip) = from_ip {
            self.auth_rate.lock().unwrap().remove(&ip);
        }
    }

    /// Associate a username (from AUTH) with a client id.
    ///
    /// Usernames are unauthenticated, so this is deliberately conservative to
    /// keep the index consistent with the live client table:
    /// - if the client is already gone (e.g. evicted for a full buffer) nothing
    ///   is inserted, so the index never points at a non-existent connection
    ///   (which would silently drop DMs);
    /// - a name already held by a *different, still-connected* client stays with
    ///   that client, so no connection can hijack another user's DMs by
    ///   re-AUTHing as them. The claim is remembered and takes effect when the
    ///   holder disconnects (see [`Registry::release_name`]);
    /// - if this client previously claimed a different name, that stale index
    ///   entry is dropped before the new one is recorded.
    async fn set_username(&self, id: ClientId, name: &str) {
        if name.is_empty() {
            return;
        }
        let mut reg = self.registry.write().await;

        // Client already gone: don't create an orphan index entry.
        if !reg.clients.contains_key(&id) {
            debug!("Ignoring AUTH for '{}': client {} already gone", name, id);
            return;
        }

        // Record the claim, giving up any previous name so no stale entry lingers.
        let previous = reg
            .clients
            .get_mut(&id)
            .and_then(|handle| handle.username.replace(name.to_string()));
        if let Some(old) = previous
            && old != name
        {
            reg.release_name(id, &old);
        }

        // Refuse to steal a name another live client already holds.
        if let Some(&owner) = reg.names.get(name)
            && owner != id
            && reg.clients.contains_key(&owner)
        {
            debug!("Client {} is waiting for in-use name '{}'", id, name);
            return;
        }

        reg.names.insert(name.to_string(), id);
        debug!("Client {} registered as '{}'", id, name);
    }

    /// Parse and relay one inbound message: learn usernames from AUTH, unicast
    /// frames addressed to one user (dropping them if that user is not
    /// connected), and broadcast everything else.
    async fn relay(&self, from: ClientId, from_ip: IpAddr, content: String) {
        match serde_json::from_str::<Envelope>(&content) {
            Ok(env) => {
                // Only the relay may announce departures or confirm delivery.
                if matches!(env.msg_type.as_str(), "SYS" | "ACK") {
                    debug!("Dropping forged {} frame from client {}", env.msg_type, from);
                    return;
                }

                // Learn the sender's username from its AUTH announcement,
                // subject to per-IP rate limiting to mitigate AUTH floods.
                if env.msg_type == "AUTH" {
                    if !self.check_and_record_auth(from_ip) {
                        return; // silently drop; connection stays open
                    }
                    self.set_username(from, &env.meta.sender).await;
                }

                // A frame for one user goes to that user or nobody. The missing
                // ACK leaves the sender's message at "sent", not "delivered".
                if let Some(recipient) = env.direct_recipient() {
                    let Some(target) = self.lookup(recipient).await else {
                        debug!("Dropping direct frame from client {}: recipient offline", from);
                        return;
                    };
                    self.unicast(target, content).await;
                    // ACK back to the sender when the message carried an ID.
                    if let Some(mid) = env.message_id.clone() {
                        self.send_ack(from, mid, recipient.to_string()).await;
                    }
                    return;
                }

                self.broadcast(from, content).await;
            }
            // Unparseable payloads keep the old dumb-relay behavior.
            Err(_) => self.broadcast(from, content).await,
        }
    }

    /// Send a delivery-receipt ACK to the original sender after a successful
    /// unicast. The ACK is in-flight only — the relay holds no message state.
    async fn send_ack(&self, sender_id: ClientId, message_id: String, recipient: String) {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let ack = serde_json::json!({
            "type": "ACK",
            "payload": "",
            "channel": "global",
            "meta": { "sender": "_relay", "timestamp": ts },
            "message_id": message_id,
            "recipient": recipient,
            "encrypted": false
        })
        .to_string();
        self.unicast(sender_id, ack).await;
    }

    /// Resolve a username to a connected client id.
    async fn lookup(&self, username: &str) -> Option<ClientId> {
        self.registry.read().await.names.get(username).copied()
    }

    /// Send a message to a single client. Evicts the client if its buffer is
    /// full (stalled reader) or closed (gone).
    async fn unicast(&self, target: ClientId, content: String) {
        let shared: Arc<str> = Arc::from(content.as_str());
        let failed = {
            let reg = self.registry.read().await;
            match reg.clients.get(&target) {
                Some(handle) => handle.tx.try_send(shared).is_err(),
                None => false,
            }
        };
        if failed {
            warn!("Dropping client {} (unicast send failed)", target);
            self.remove_clients(&[target]).await;
        }
    }

    /// Broadcast a message to all clients except the sender.
    /// Builds one `Arc<str>` and sends refcount increments — O(1) allocation
    /// regardless of connected client count.
    ///
    /// Uses non-blocking `try_send`: a client whose buffer is full (a slow or
    /// stalled reader) is evicted rather than allowed to apply backpressure to
    /// the whole relay or grow memory without bound.
    async fn broadcast(&self, from: ClientId, content: String) {
        let shared: Arc<str> = Arc::from(content.as_str());
        let mut failed_clients = Vec::new();

        {
            let reg = self.registry.read().await;
            for (&client_id, handle) in reg.clients.iter() {
                // Don't echo back to sender
                if client_id == from {
                    continue;
                }
                // try_send never awaits: Full (slow client) and Closed (gone)
                // both mean "drop this client".
                if handle.tx.try_send(Arc::clone(&shared)).is_err() {
                    failed_clients.push(client_id);
                }
            }
        }

        if !failed_clients.is_empty() {
            self.remove_clients(&failed_clients).await;
        }
    }

    /// Remove dead clients, announcing the departure of any users they were.
    async fn remove_clients(&self, ids: &[ClientId]) {
        self.registry.write().await.disconnect(ids);
    }

    /// Get the current number of connected clients
    pub async fn client_count(&self) -> usize {
        self.registry.read().await.clients.len()
    }
}

impl Default for RelayState {
    fn default() -> Self {
        Self::new()
    }
}

/// Handle a WebSocket connection
pub async fn handle_websocket(socket: WebSocket, state: RelayState, from_ip: IpAddr) {
    // Split the WebSocket into sender and receiver
    let (mut ws_tx, mut ws_rx) = socket.split();

    // Register this client (rejecting if the relay is at capacity)
    let (client_id, mut broadcast_rx) = match state.try_register_client(from_ip).await {
        Some(registration) => registration,
        None => {
            // Politely close: server is full.
            let _ = ws_tx.send(Message::Close(None)).await;
            return;
        }
    };

    // Spawn a task to forward broadcast messages to this client.
    // Also send periodic pings to keep the connection alive.
    let mut send_task = tokio::spawn(async move {
        let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(30));
        heartbeat.tick().await; // First tick completes immediately

        loop {
            tokio::select! {
                // Send heartbeat ping
                _ = heartbeat.tick() => {
                    if ws_tx.send(Message::Ping(vec![].into())).await.is_err() {
                        break; // Client disconnected
                    }
                }

                // Forward routed/broadcast messages.
                // msg is Arc<str>; allocate the String here (unavoidable for WS send),
                // but the channel itself held only a refcount, not a full copy.
                Some(msg) = broadcast_rx.recv() => {
                    if ws_tx.send(Message::Text((*msg).to_owned().into())).await.is_err() {
                        break; // Client disconnected
                    }
                }

                // Channel closed
                else => break,
            }
        }
    });

    // Handle incoming messages from this client
    let state_clone = state.clone();
    let mut recv_task = tokio::spawn(async move {
        loop {
            let result = match tokio::time::timeout(IDLE_TIMEOUT, ws_rx.next()).await {
                Ok(Some(result)) => result,
                Ok(None) => break,
                Err(_) => {
                    info!("Client {} went silent, closing", client_id);
                    break;
                }
            };
            match result {
                Ok(Message::Text(text)) => {
                    // Drop and log oversized frames rather than relaying them.
                    if text.len() > MAX_MESSAGE_BYTES {
                        warn!(
                            "Client {} sent oversized message ({} bytes > {}), closing",
                            client_id,
                            text.len(),
                            MAX_MESSAGE_BYTES
                        );
                        break;
                    }

                    debug!("Client {} sent: {} bytes", client_id, text.len());

                    // Parse-and-route. text is Utf8Bytes (axum 0.8); .to_string()
                    // is the required conversion. relay() decides unicast vs broadcast.
                    state_clone.relay(client_id, from_ip, text.to_string()).await;
                }
                Ok(Message::Close(_)) => {
                    info!("Client {} sent close frame", client_id);
                    break;
                }
                Ok(Message::Ping(_data)) => {
                    debug!("Client {} sent ping", client_id);
                    // Pongs are handled automatically by axum
                }
                Ok(Message::Pong(_)) => {
                    debug!("Client {} sent pong", client_id);
                }
                Ok(Message::Binary(_)) => {
                    warn!("Client {} sent binary data (ignored)", client_id);
                }
                Err(e) => {
                    warn!("WebSocket error for client {}: {}", client_id, e);
                    break;
                }
            }
        }
    });

    // Wait for either task to finish (disconnect)
    tokio::select! {
        _ = &mut send_task => {
            debug!("Send task finished for client {}", client_id);
            recv_task.abort();
        }
        _ = &mut recv_task => {
            debug!("Recv task finished for client {}", client_id);
            send_task.abort();
        }
    }

    // Unregister the client
    state.unregister_client(client_id).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ip() -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    }

    fn test_ip2() -> IpAddr {
        "10.0.0.1".parse().unwrap()
    }

    /// Build an AUTH wire message for `user` (matches the client's format).
    fn auth_json(user: &str) -> String {
        format!(
            r#"{{"type":"AUTH","payload":"{user}","channel":"global","meta":{{"sender":"{user}","timestamp":0}},"action":false}}"#
        )
    }

    /// Build a DM message from `sender` to `recipient` on a dm: channel.
    fn dm_json(sender: &str, recipient: &str) -> String {
        format!(
            r#"{{"type":"MSG","payload":"ciphertext","channel":"dm:{sender}:{recipient}","meta":{{"sender":"{sender}","timestamp":0}},"encrypted":true,"recipient":"{recipient}","action":false}}"#
        )
    }

    /// Build a DM with an explicit `message_id` so the relay sends an ACK.
    fn dm_json_with_id(sender: &str, recipient: &str, id: &str) -> String {
        format!(
            r#"{{"type":"MSG","payload":"ciphertext","channel":"dm:{sender}:{recipient}","meta":{{"sender":"{sender}","timestamp":0}},"encrypted":true,"recipient":"{recipient}","action":false,"message_id":"{id}"}}"#
        )
    }

    #[tokio::test]
    async fn rejects_connections_beyond_capacity() {
        let state = RelayState::with_limits(2, 8);

        let first = state.try_register_client(test_ip()).await;
        let second = state.try_register_client(test_ip()).await;
        assert!(first.is_some());
        assert!(second.is_some());
        assert_eq!(state.client_count().await, 2);

        // Third connection is over capacity and must be rejected.
        assert!(state.try_register_client(test_ip()).await.is_none());
        assert_eq!(state.client_count().await, 2);

        drop((first, second));
    }

    #[tokio::test]
    async fn evicts_client_with_full_buffer() {
        let state = RelayState::with_limits(10, 2);

        // Slow client: registered but never drains its receiver.
        let (_slow_id, _slow_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (sender_id, _sender_rx) = state.try_register_client(test_ip()).await.unwrap();
        assert_eq!(state.client_count().await, 2);

        // Broadcast more than the slow client's buffer (capacity 2) can hold.
        for i in 0..5 {
            state.broadcast(sender_id, format!("msg {i}")).await;
        }

        assert_eq!(state.client_count().await, 1);
    }

    #[tokio::test]
    async fn broadcast_delivers_to_other_clients() {
        let state = RelayState::with_limits(10, 8);

        let (sender_id, _sender_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (_recipient_id, mut recipient_rx) = state.try_register_client(test_ip()).await.unwrap();

        state.broadcast(sender_id, "hello".to_string()).await;

        let received = recipient_rx.recv().await.expect("recipient should receive");
        assert_eq!(&*received, "hello");
        assert_eq!(state.client_count().await, 2);
    }

    #[tokio::test]
    async fn broadcast_does_not_echo_to_sender() {
        let state = RelayState::with_limits(10, 8);

        let (sender_id, mut sender_rx) = state.try_register_client(test_ip()).await.unwrap();
        state.broadcast(sender_id, "no echo".to_string()).await;

        assert!(sender_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn dm_is_unicast_only_to_recipient() {
        let state = RelayState::with_limits(10, 8);

        let (alice, mut alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (_bob, mut bob_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (_carol, mut carol_rx) = state.try_register_client(test_ip()).await.unwrap();

        // Everyone authenticates so the relay learns the name -> id map.
        state.relay(alice, test_ip(), auth_json("alice")).await;
        state.relay(_bob, test_ip(), auth_json("bob")).await;
        state.relay(_carol, test_ip(), auth_json("carol")).await;

        // Drain the AUTH broadcasts each client received.
        while bob_rx.try_recv().is_ok() {}
        while carol_rx.try_recv().is_ok() {}
        while alice_rx.try_recv().is_ok() {}

        // Alice DMs bob.
        state.relay(alice, test_ip(), dm_json("alice", "bob")).await;

        // Bob receives exactly the DM; carol receives nothing.
        let got = bob_rx.try_recv().expect("bob should get the DM");
        assert!(got.contains("\"recipient\":\"bob\""));
        assert!(carol_rx.try_recv().is_err(), "carol must not receive the DM");
        assert!(alice_rx.try_recv().is_err(), "sender must not get an echo");
    }

    #[tokio::test]
    async fn dm_to_offline_recipient_reaches_nobody() {
        let state = RelayState::with_limits(10, 8);

        let (alice, _alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (_bob, mut bob_rx) = state.try_register_client(test_ip()).await.unwrap();

        state.relay(alice, test_ip(), auth_json("alice")).await;
        state.relay(_bob, test_ip(), auth_json("bob")).await;
        while bob_rx.try_recv().is_ok() {}

        // Broadcasting this would show bob that alice is messaging carol.
        state.relay(alice, test_ip(), dm_json("alice", "carol")).await;
        assert!(bob_rx.try_recv().is_err(), "bystander must not see the DM");
    }

    #[tokio::test]
    async fn dm_typing_without_recipient_goes_only_to_the_peer() {
        let state = RelayState::with_limits(10, 8);
        let (alice, _alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (bob, mut bob_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (carol, mut carol_rx) = state.try_register_client(test_ip()).await.unwrap();
        state.relay(alice, test_ip(), auth_json("alice")).await;
        state.relay(bob, test_ip(), auth_json("bob")).await;
        state.relay(carol, test_ip(), auth_json("carol")).await;
        while bob_rx.try_recv().is_ok() {}
        while carol_rx.try_recv().is_ok() {}

        // Clients up to v0.7.1 send DM typing indicators without a recipient.
        let typing = |channel: &str| {
            format!(
                r#"{{"type":"TYPING","payload":"","channel":"{channel}","meta":{{"sender":"alice","timestamp":0}},"is_typing":true}}"#
            )
        };
        state.relay(alice, test_ip(), typing("dm:alice:bob")).await;
        assert!(bob_rx.try_recv().is_ok());
        assert!(carol_rx.try_recv().is_err(), "bystander must not see DM typing");

        // A DM channel the sender is not part of is dropped, not broadcast.
        state.relay(alice, test_ip(), typing("dm:bob:carol")).await;
        assert!(bob_rx.try_recv().is_err());
        assert!(carol_rx.try_recv().is_err());

        // Typing in global still reaches everyone.
        state.relay(alice, test_ip(), typing("global")).await;
        assert!(bob_rx.try_recv().is_ok());
        assert!(carol_rx.try_recv().is_ok());
    }

    #[tokio::test]
    async fn departure_is_announced_to_everyone_else() {
        let state = RelayState::with_limits(10, 8);
        let (alice, mut alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (bob, _bob_rx) = state.try_register_client(test_ip()).await.unwrap();
        state.relay(alice, test_ip(), auth_json("alice")).await;
        state.relay(bob, test_ip(), auth_json("bob")).await;
        while alice_rx.try_recv().is_ok() {}

        state.unregister_client(bob).await;
        let notice = alice_rx.try_recv().expect("alice should hear that bob left");
        assert!(notice.contains(r#""type":"SYS""#), "{notice}");
        assert!(notice.contains(r#""payload":"left""#), "{notice}");
        assert!(notice.contains(r#""sender":"bob""#), "{notice}");

        // Unregistering again (already evicted) must not repeat the notice.
        state.unregister_client(bob).await;
        assert!(alice_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn departure_is_not_announced_if_the_user_is_still_connected() {
        let state = RelayState::with_limits(10, 8);
        let (alice, mut alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (old, _old_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (new, _new_rx) = state.try_register_client(test_ip()).await.unwrap();
        state.relay(alice, test_ip(), auth_json("alice")).await;
        state.relay(old, test_ip(), auth_json("bob")).await;
        state.relay(new, test_ip(), auth_json("bob")).await;
        while alice_rx.try_recv().is_ok() {}

        state.unregister_client(old).await;
        assert!(alice_rx.try_recv().is_err(), "bob is still connected");
        state.unregister_client(new).await;
        assert!(alice_rx.try_recv().is_ok(), "bob has now left");
    }

    #[tokio::test]
    async fn clients_cannot_forge_relay_frames() {
        let state = RelayState::with_limits(10, 8);
        let (mallory, _mallory_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (_alice, mut alice_rx) = state.try_register_client(test_ip()).await.unwrap();

        for kind in ["SYS", "ACK"] {
            let forged = format!(
                r#"{{"type":"{kind}","payload":"left","channel":"global","meta":{{"sender":"bob","timestamp":0}}}}"#
            );
            state.relay(mallory, test_ip(), forged).await;
            assert!(alice_rx.try_recv().is_err(), "{kind} must not be relayed");
        }
    }

    #[tokio::test]
    async fn reconnected_client_takes_over_its_name_when_the_old_one_dies() {
        let state = RelayState::with_limits(10, 8);
        let (old, _old_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (new, _new_rx) = state.try_register_client(test_ip()).await.unwrap();
        state.relay(old, test_ip(), auth_json("bob")).await;

        // Bob reconnects before the relay notices the old connection is dead.
        state.relay(new, test_ip(), auth_json("bob")).await;
        assert_eq!(state.lookup("bob").await, Some(old));

        state.unregister_client(old).await;
        assert_eq!(state.lookup("bob").await, Some(new));

        state.unregister_client(new).await;
        assert_eq!(state.lookup("bob").await, None);
    }

    #[tokio::test]
    async fn group_message_is_broadcast_not_unicast() {
        let state = RelayState::with_limits(10, 8);

        let (alice, _alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (_bob, mut bob_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (_carol, mut carol_rx) = state.try_register_client(test_ip()).await.unwrap();

        state.relay(alice, test_ip(), auth_json("alice")).await;
        state.relay(_bob, test_ip(), auth_json("bob")).await;
        state.relay(_carol, test_ip(), auth_json("carol")).await;
        while bob_rx.try_recv().is_ok() {}
        while carol_rx.try_recv().is_ok() {}

        // Group message: recipient is set to the group id, channel is group:*.
        let group = r#"{"type":"MSG","payload":"ct","channel":"group:team","meta":{"sender":"alice","timestamp":0},"encrypted":true,"recipient":"group:team","action":false}"#;
        state.relay(alice, test_ip(), group.to_string()).await;

        // Both other members receive it (broadcast), not just one.
        assert!(bob_rx.try_recv().is_ok());
        assert!(carol_rx.try_recv().is_ok());
    }

    #[tokio::test]
    async fn username_is_cleared_on_disconnect() {
        let state = RelayState::with_limits(10, 8);

        let (alice, _alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        state.relay(alice, test_ip(), auth_json("alice")).await;
        assert_eq!(state.lookup("alice").await, Some(alice));

        state.unregister_client(alice).await;
        assert_eq!(state.lookup("alice").await, None);
        assert_eq!(state.client_count().await, 0);
    }

    #[tokio::test]
    async fn reauth_under_new_name_drops_stale_index_entry() {
        let state = RelayState::with_limits(10, 8);

        let (alice, _alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        state.relay(alice, test_ip(), auth_json("alice")).await;
        assert_eq!(state.lookup("alice").await, Some(alice));

        // Same connection re-AUTHs under a different name: the old entry must go.
        state.relay(alice, test_ip(), auth_json("alice2")).await;
        assert_eq!(state.lookup("alice").await, None, "stale name must be dropped");
        assert_eq!(state.lookup("alice2").await, Some(alice));
    }

    #[tokio::test]
    async fn cannot_hijack_a_live_clients_name() {
        let state = RelayState::with_limits(10, 8);

        let (alice, _alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (mallory, _mallory_rx) = state.try_register_client(test_ip()).await.unwrap();

        state.relay(alice, test_ip(), auth_json("alice")).await;
        // Mallory tries to claim "alice" while alice is still connected.
        state.relay(mallory, test_ip(), auth_json("alice")).await;

        // The name still routes to the original owner, not the impostor.
        assert_eq!(state.lookup("alice").await, Some(alice));
    }

    #[tokio::test]
    async fn auth_for_absent_client_creates_no_orphan_entry() {
        let state = RelayState::with_limits(10, 8);

        // An id that was never registered (mimics a client evicted before its
        // AUTH was processed) must not leave a dangling name in the index.
        state.set_username(999, "ghost").await;
        assert_eq!(state.lookup("ghost").await, None);
    }

    #[tokio::test]
    async fn ack_sent_to_sender_on_dm_unicast() {
        let state = RelayState::with_limits(10, 8);
        let (alice, mut alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (_bob, mut bob_rx) = state.try_register_client(test_ip()).await.unwrap();

        state.relay(alice, test_ip(), auth_json("alice")).await;
        state.relay(_bob, test_ip(), auth_json("bob")).await;
        while alice_rx.try_recv().is_ok() {}
        while bob_rx.try_recv().is_ok() {}

        state
            .relay(alice, test_ip(), dm_json_with_id("alice", "bob", "test-uuid-1"))
            .await;

        // Bob receives the DM.
        let got = bob_rx.try_recv().expect("bob should receive the DM");
        assert!(got.contains("\"recipient\":\"bob\""));

        // Alice receives an ACK with the original message_id.
        let ack = alice_rx.try_recv().expect("sender should receive an ACK");
        assert!(ack.contains("\"type\":\"ACK\""), "ACK type: {ack}");
        assert!(ack.contains("\"message_id\":\"test-uuid-1\""), "ACK id: {ack}");
        assert!(ack.contains("\"recipient\":\"bob\""), "ACK recipient: {ack}");
    }

    #[tokio::test]
    async fn no_ack_when_message_id_absent() {
        let state = RelayState::with_limits(10, 8);
        let (alice, mut alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (_bob, mut bob_rx) = state.try_register_client(test_ip()).await.unwrap();

        state.relay(alice, test_ip(), auth_json("alice")).await;
        state.relay(_bob, test_ip(), auth_json("bob")).await;
        while alice_rx.try_recv().is_ok() {}
        while bob_rx.try_recv().is_ok() {}

        // DM without a message_id — relay must not send an ACK.
        state.relay(alice, test_ip(), dm_json("alice", "bob")).await;
        bob_rx.try_recv().expect("bob should receive the DM");
        assert!(alice_rx.try_recv().is_err(), "no ACK when message_id absent");
    }

    #[tokio::test]
    async fn no_ack_when_recipient_is_offline() {
        let state = RelayState::with_limits(10, 8);
        let (alice, mut alice_rx) = state.try_register_client(test_ip()).await.unwrap();
        let (_bystander, _bystander_rx) = state.try_register_client(test_ip()).await.unwrap();

        state.relay(alice, test_ip(), auth_json("alice")).await;
        while alice_rx.try_recv().is_ok() {}

        // DM to an unknown recipient is dropped, so there is no ACK.
        state
            .relay(alice, test_ip(), dm_json_with_id("alice", "nobody", "test-uuid-2"))
            .await;
        assert!(alice_rx.try_recv().is_err(), "no ACK for an undelivered DM");
    }

    // ── Auth rate-limiting tests ─────────────────────────────────────────────

    #[test]
    fn test_auth_rate_allows_under_threshold() {
        let state = RelayState::with_limits(10, 8);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        for _ in 0..60 {
            assert!(state.check_and_record_auth(ip));
        }
    }

    #[test]
    fn test_auth_rate_blocks_at_threshold() {
        let state = RelayState::with_limits(10, 8);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        for _ in 0..60 {
            state.check_and_record_auth(ip);
        }
        assert!(!state.check_and_record_auth(ip), "61st AUTH must be rejected");
    }

    #[test]
    fn test_auth_rate_resets_after_window() {
        let state = RelayState::with_limits(10, 8);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let short = Duration::from_millis(50);

        for _ in 0..3 {
            assert!(state.check_and_record_auth_with(ip, 3, short));
        }
        assert!(!state.check_and_record_auth_with(ip, 3, short));
        std::thread::sleep(Duration::from_millis(60));
        assert!(state.check_and_record_auth_with(ip, 3, short), "counter must reset after window");
    }

    #[test]
    fn test_auth_rate_separate_ips_tracked_independently() {
        let state = RelayState::with_limits(10, 8);
        let ip1: IpAddr = test_ip();
        let ip2: IpAddr = test_ip2();
        for _ in 0..60 {
            state.check_and_record_auth(ip1);
        }
        // ip1 is now blocked; ip2 must be unaffected
        assert!(!state.check_and_record_auth(ip1));
        assert!(state.check_and_record_auth(ip2));
    }
}
