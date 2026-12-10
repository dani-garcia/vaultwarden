use std::{
    net::IpAddr,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

use bytes::Bytes;
use chrono::{NaiveDateTime, Utc};
use rmpv::Value;
use rocket::{
    Route,
    futures::{SinkExt, StreamExt},
};
use rocket_ws::{Channel, Message, WebSocket, stream::DuplexStream};
use tokio::sync::mpsc::{Receiver, Sender, error::TrySendError};

use crate::{
    CONFIG, Error,
    auth::{ClientIp, WsAccessTokenHeader},
    db::{
        DbConn, DbPool,
        models::{
            AuthRequestId, Cipher, CollectionId, Device, DeviceId, Folder, Membership, MembershipStatus, OrgPolicy,
            PushId, Send as DbSend, User, UserId,
        },
    },
};

use super::{
    push::push_auth_request, push::push_auth_response, push::push_policy_updates, push_cipher_update,
    push_folder_update, push_logout, push_send_update, push_user_update,
};

pub static WS_USERS: LazyLock<Arc<WebSocketUsers>> = LazyLock::new(|| {
    Arc::new(WebSocketUsers {
        map: Arc::new(dashmap::DashMap::new()),
    })
});

pub static WS_ANONYMOUS_SUBSCRIPTIONS: LazyLock<Arc<AnonymousWebSocketSubscriptions>> = LazyLock::new(|| {
    Arc::new(AnonymousWebSocketSubscriptions {
        map: Arc::new(dashmap::DashMap::new()),
        connections: Arc::new(dashmap::DashMap::new()),
    })
});

/// The anonymous hub needs no authentication, so bound how much a single client can hold open.
/// One connection is needed per pending login request, several at once are only expected behind NAT.
const MAX_ANONYMOUS_CONNECTIONS_PER_IP: u32 = 25;

/// How often a Ping is sent to the client.
const WS_PING_INTERVAL: Duration = Duration::from_secs(15);

/// Close the connection if nothing, not even a Pong, was received from the client for this long.
/// Otherwise half-open connections (client gone without a FIN, e.g. behind a proxy or NAT) are kept forever.
/// Same as the default `ClientTimeoutInterval` of ASP.NET Core SignalR, which the official server uses.
const WS_CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// A client that stops reading fills the socket buffers, and the write would otherwise wait forever.
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

static NOTIFICATIONS_DISABLED: LazyLock<bool> = LazyLock::new(|| !CONFIG.enable_websocket() && !CONFIG.push_enabled());

pub fn routes() -> Vec<Route> {
    if CONFIG.enable_websocket() {
        routes![websockets_hub, anonymous_websockets_hub]
    } else {
        info!("WebSocket are disabled, realtime sync functionality will not work!");
        routes![]
    }
}

#[derive(FromForm, Debug)]
struct WsAccessToken {
    access_token: Option<String>,
}

struct WSEntryMapGuard {
    users: Arc<WebSocketUsers>,
    user_uuid: UserId,
    entry_uuid: uuid::Uuid,
    addr: IpAddr,
}

impl WSEntryMapGuard {
    fn new(users: Arc<WebSocketUsers>, user_uuid: UserId, entry_uuid: uuid::Uuid, addr: IpAddr) -> Self {
        Self {
            users,
            user_uuid,
            entry_uuid,
            addr,
        }
    }
}

impl Drop for WSEntryMapGuard {
    fn drop(&mut self) {
        info!("Closing WS connection from {}", self.addr);
        if let Some(mut entry) = self.users.map.get_mut(self.user_uuid.as_ref()) {
            entry.retain(|(uuid, _)| uuid != &self.entry_uuid);
        }
    }
}

struct WSAnonymousEntryMapGuard {
    subscriptions: Arc<AnonymousWebSocketSubscriptions>,
    token: String,
    entry_uuid: uuid::Uuid,
    addr: IpAddr,
}

impl WSAnonymousEntryMapGuard {
    fn new(
        subscriptions: Arc<AnonymousWebSocketSubscriptions>,
        token: String,
        entry_uuid: uuid::Uuid,
        addr: IpAddr,
    ) -> Self {
        Self {
            subscriptions,
            token,
            entry_uuid,
            addr,
        }
    }
}

impl Drop for WSAnonymousEntryMapGuard {
    fn drop(&mut self) {
        info!("Closing WS connection from {}", self.addr);
        if let Some(mut entry) = self.subscriptions.map.get_mut(&self.token) {
            entry.retain(|(uuid, _)| uuid != &self.entry_uuid);
        }
        self.subscriptions.map.remove_if(&self.token, |_, senders| senders.is_empty());
        self.subscriptions.release(self.addr);
    }
}

#[get("/hub?<data..>")]
fn websockets_hub(
    ws: WebSocket,
    data: WsAccessToken,
    ip: ClientIp,
    header_token: WsAccessTokenHeader,
) -> Result<Channel<'static>, Error> {
    info!("Accepting Rocket WS connection from {}", ip.ip);

    let token = if let Some(token) = data.access_token {
        token
    } else if let Some(token) = header_token.access_token {
        token
    } else {
        err_code!("Invalid claim", 401)
    };

    let Ok(claims) = crate::auth::decode_login(&token) else {
        err_code!("Invalid token", 401)
    };

    let (rx, guard) = {
        let users = Arc::clone(&WS_USERS);

        // Add a channel to send messages to this client to the map
        let entry_uuid = uuid::Uuid::new_v4();
        let (tx, rx) = tokio::sync::mpsc::channel::<Message>(100);
        users.map.entry(claims.sub.to_string()).or_default().push((entry_uuid, tx));

        // Once the guard goes out of scope, the connection will have been closed and the entry will be deleted from the map
        (rx, WSEntryMapGuard::new(users, claims.sub, entry_uuid, ip.ip))
    };

    Ok(ws.channel(move |stream| Box::pin(serve_ws_connection(stream, rx, guard))))
}

#[get("/anonymous-hub?<token..>")]
fn anonymous_websockets_hub(ws: WebSocket, token: String, ip: ClientIp) -> Result<Channel<'static>, Error> {
    info!("Accepting Anonymous Rocket WS connection from {}", ip.ip);

    let (rx, guard) = {
        let subscriptions = Arc::clone(&WS_ANONYMOUS_SUBSCRIPTIONS);

        if !subscriptions.try_reserve(ip.ip) {
            err_code!("Too many connections", 429)
        }

        // Add a channel to send messages to this client to the map.
        // Clients reconnect with the same token while a login request is still pending, so keep
        // every subscriber instead of replacing, otherwise the older one takes the newer one down.
        let (tx, rx) = tokio::sync::mpsc::channel::<Message>(100);
        let entry_uuid = uuid::Uuid::new_v4();
        subscriptions.map.entry(token.clone()).or_default().push((entry_uuid, tx));

        // Once the guard goes out of scope, the connection will have been closed and the entry will be deleted from the map
        (rx, WSAnonymousEntryMapGuard::new(subscriptions, token, entry_uuid, ip.ip))
    };

    Ok(ws.channel(move |stream| Box::pin(serve_ws_connection(stream, rx, guard))))
}

/// The guard removes the connection from its map once this returns.
async fn serve_ws_connection<G: Send>(
    mut ws: DuplexStream,
    mut rx: Receiver<Message>,
    _guard: G,
) -> rocket_ws::result::Result<()> {
    let mut interval = tokio::time::interval(WS_PING_INTERVAL);
    let mut last_received = Instant::now();
    loop {
        let reply = tokio::select! {
            res = ws.next() => match res {
                Some(Ok(message)) => {
                    // Any message, including a Pong, means the client is still there
                    last_received = Instant::now();

                    match message {
                        Message::Ping(ping) => Some(Message::Pong(ping)),
                        Message::Pong(_) => None,

                        // We should receive an initial message with the protocol and version, and we will reply to it
                        Message::Text(ref message) => {
                            let msg = message.strip_suffix(RECORD_SEPARATOR as char).unwrap_or(message);
                            (serde_json::from_str(msg).ok() == Some(INITIAL_MESSAGE))
                                .then(|| Message::binary(INITIAL_RESPONSE))
                        }

                        // tungstenite queues the reply to a `Close` by itself, so send it before ending the connection.
                        // The flush reports the closed connection as an error once the reply is out.
                        Message::Close(_) => {
                            tokio::time::timeout(WS_WRITE_TIMEOUT, ws.flush()).await.ok();
                            break;
                        }

                        _ => Some(message),
                    }
                }
                _ => break,
            },

            res = rx.recv() => match res {
                Some(update) => Some(update),
                None => break,
            },

            _ = interval.tick() => {
                // The client stopped responding without closing the connection, drop it
                if last_received.elapsed() > WS_CLIENT_TIMEOUT {
                    break;
                }
                Some(Message::Ping(PING))
            }
        };

        if let Some(reply) = reply {
            match tokio::time::timeout(WS_WRITE_TIMEOUT, ws.send(reply)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    debug!("Error writing to WS connection: {e}");
                    break;
                }
                Err(_) => {
                    warn!("Closing WS connection that stopped reading");
                    break;
                }
            }
        }
    }
    Ok(())
}

//
// Websockets server
//

fn serialize(val: &Value) -> Bytes {
    use rmpv::encode::write_value;

    let mut buf = Vec::new();
    write_value(&mut buf, val).expect("Error encoding MsgPack");

    // Add size bytes at the start
    // Extracted from BinaryMessageFormat.js
    let mut size: usize = buf.len();
    let mut len_buf: Vec<u8> = Vec::new();

    loop {
        #[expect(clippy::cast_possible_truncation, reason = "masked to 7 bits, fits u8")]
        let mut size_part = (size & 0x7f) as u8;
        size >>= 7;

        if size > 0 {
            size_part |= 0x80;
        }

        len_buf.push(size_part);

        if size == 0 {
            break;
        }
    }

    len_buf.append(&mut buf);
    len_buf.into()
}

fn serialize_date(date: NaiveDateTime) -> Value {
    let seconds: i64 = date.and_utc().timestamp();
    let nanos: i64 = date.and_utc().timestamp_subsec_nanos().into();
    let timestamp = (nanos << 34) | seconds;

    let bs = timestamp.to_be_bytes();

    // -1 is Timestamp
    // https://github.com/msgpack/msgpack/blob/master/spec.md#timestamp-extension-type
    Value::Ext(-1, bs.to_vec())
}

fn convert_option<T: Into<Value>>(option: Option<T>) -> Value {
    match option {
        Some(a) => a.into(),
        None => Value::Nil,
    }
}

const RECORD_SEPARATOR: u8 = 0x1e;
const INITIAL_RESPONSE: Bytes = Bytes::from_static(&[0x7b, 0x7d, RECORD_SEPARATOR]); // {, }, <RS>
const PING: Bytes = Bytes::from_static(&[0x02, 0x91, 0x06]);

#[derive(Deserialize, Copy, Clone, Eq, PartialEq)]
struct InitialMessage<'a> {
    protocol: &'a str,
    version: i32,
}

static INITIAL_MESSAGE: InitialMessage<'static> = InitialMessage {
    protocol: "messagepack",
    version: 1,
};

// We attach the UUID to the sender so we can differentiate them when we need to remove them from the Vec
type UserSenders = (uuid::Uuid, Sender<Message>);

/// Returns the connections to drop. A full channel means the connection stopped reading: its task is stuck writing to
/// the socket, and waiting for room would block the caller, which usually holds a database connection. Once all its
/// senders are dropped, the connection ends as soon as its task can run again.
fn queue_update(senders: &[UserSenders], data: &Bytes) -> Vec<uuid::Uuid> {
    let mut stalled = Vec::new();
    for (entry_uuid, sender) in senders {
        match sender.try_send(Message::binary(data.clone())) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => stalled.push(*entry_uuid),
            Err(e) => error!("Error sending WS update {e}"),
        }
    }
    stalled
}

#[derive(Clone)]
pub struct WebSocketUsers {
    map: Arc<dashmap::DashMap<String, Vec<UserSenders>>>,
}

impl WebSocketUsers {
    fn send_update(&self, user_id: &UserId, data: &Bytes) {
        let Some(senders) = self.map.get(user_id.as_ref()).map(|v| v.clone()) else {
            return;
        };
        let stalled = queue_update(&senders, data);
        if !stalled.is_empty() {
            warn!("Dropping {} WS connection(s) of user {user_id} that stopped reading updates", stalled.len());
            if let Some(mut entry) = self.map.get_mut(user_id.as_ref()) {
                entry.retain(|(uuid, _)| !stalled.contains(uuid));
            }
        }
    }

    // NOTE: The last modified date needs to be updated before calling these methods
    pub async fn send_user_update(&self, ut: UpdateType, user: &User, push_uuid: Option<&PushId>, conn: &DbConn) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let data = create_update(
            vec![("UserId".into(), user.uuid.to_string().into()), ("Date".into(), serialize_date(user.updated_at))],
            ut,
            None,
        );

        if CONFIG.enable_websocket() {
            self.send_update(&user.uuid, &data);
        }

        if CONFIG.push_enabled() {
            push_user_update(ut, user, push_uuid, conn).await;
        }
    }

    pub async fn send_logout(&self, user: &User, acting_device: Option<&Device>, conn: &DbConn) {
        self.send_logout_with_reason(user, acting_device, None, conn).await;
    }

    /// A logout that clients may handle differently depending on `reason`
    pub async fn send_logout_with_reason(
        &self,
        user: &User,
        acting_device: Option<&Device>,
        reason: Option<LogOutReason>,
        conn: &DbConn,
    ) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let mut payload =
            vec![("UserId".into(), user.uuid.to_string().into()), ("Date".into(), serialize_date(user.updated_at))];
        if let Some(reason) = reason {
            payload.push(("Reason".into(), (reason as i32).into()));
        }
        let data = create_update(payload, UpdateType::LogOut, acting_device.map(|d| &d.uuid));

        if CONFIG.enable_websocket() {
            self.send_update(&user.uuid, &data);
        }

        if CONFIG.push_enabled() {
            push_logout(user, acting_device, reason, conn).await;
        }
    }

    pub async fn send_folder_update(&self, ut: UpdateType, folder: &Folder, device: &Device, conn: &DbConn) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let data = create_update(
            vec![
                ("Id".into(), folder.uuid.to_string().into()),
                ("UserId".into(), folder.user_uuid.to_string().into()),
                ("RevisionDate".into(), serialize_date(folder.updated_at)),
            ],
            ut,
            Some(&device.uuid),
        );

        if CONFIG.enable_websocket() {
            self.send_update(&folder.user_uuid, &data);
        }

        if CONFIG.push_enabled() {
            push_folder_update(ut, folder, device, conn).await;
        }
    }

    pub async fn send_cipher_update(
        &self,
        ut: UpdateType,
        cipher: &Cipher,
        user_ids: &[UserId],
        device: &Device,
        collection_uuids: Option<Vec<CollectionId>>,
        conn: &DbConn,
    ) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let org_id = convert_option(cipher.organization_uuid.as_deref());
        // Depending if there are collections provided or not, we need to have different values for the following variables.
        // The user_uuid should be `null`, and the revision date should be set to now, else the clients won't sync the collection change.
        let (user_id, collection_uuids, revision_date) = if let Some(collection_uuids) = collection_uuids {
            (
                Value::Nil,
                Value::Array(collection_uuids.into_iter().map(|v| v.to_string().into()).collect::<Vec<Value>>()),
                serialize_date(Utc::now().naive_utc()),
            )
        } else {
            (convert_option(cipher.user_uuid.as_deref()), Value::Nil, serialize_date(cipher.updated_at))
        };

        let data = create_update(
            vec![
                ("Id".into(), cipher.uuid.to_string().into()),
                ("UserId".into(), user_id),
                ("OrganizationId".into(), org_id),
                ("CollectionIds".into(), collection_uuids),
                ("RevisionDate".into(), revision_date),
            ],
            ut,
            Some(&device.uuid), // Acting device id (unique device/app uuid)
        );

        if CONFIG.enable_websocket() {
            for uuid in user_ids {
                self.send_update(uuid, &data);
            }
        }

        if CONFIG.push_enabled() && user_ids.len() == 1 {
            push_cipher_update(ut, cipher, device, conn).await;
        }
    }

    pub async fn send_send_update(
        &self,
        ut: UpdateType,
        send: &DbSend,
        user_ids: &[UserId],
        device: &Device,
        conn: &DbConn,
    ) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }

        let data = create_update(
            vec![
                ("Id".into(), send.uuid.to_string().into()),
                ("UserId".into(), send.user_uuid.to_string().into()),
                ("RevisionDate".into(), serialize_date(send.revision_date)),
            ],
            ut,
            None,
        );

        if CONFIG.enable_websocket() {
            for uuid in user_ids {
                self.send_update(uuid, &data);
            }
        }
        if CONFIG.push_enabled() && user_ids.len() == 1 {
            push_send_update(ut, send, device, conn).await;
        }
    }

    pub async fn send_policy_member_revocation(&self, user_id: &UserId, previous: MembershipStatus, conn: &DbConn) {
        // Policy revocation refreshes the account revision separately. Previously confirmed members
        // also need to resync cached organization keys when the policy write itself fails.
        if previous == MembershipStatus::Confirmed
            && !*NOTIFICATIONS_DISABLED
            && let Some(user) = User::find_by_uuid(user_id, conn).await
        {
            self.send_user_update(UpdateType::SyncOrgKeys, &user, None, conn).await;
        }
    }

    pub async fn send_policy_update(&self, policy: &OrgPolicy, conn: &DbConn, pool: &DbPool) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        if CONFIG.enable_websocket() {
            let data = create_policy_update(policy);
            match Membership::find_confirmed_user_ids_by_org(&policy.org_uuid, conn).await {
                Ok(user_ids) => {
                    for user_id in &user_ids {
                        self.send_update(user_id, &data);
                    }
                }
                Err(e) => warn!("Could not load WebSocket recipients for policy update: {e:#?}"),
            }
        }

        if CONFIG.push_enabled() {
            match Device::find_push_users_by_org(&policy.org_uuid, conn).await {
                Ok(push_user_ids) => push_policy_updates(policy, push_user_ids, pool),
                Err(e) => warn!("Could not load push recipients for policy update: {e:#?}"),
            }
        }
    }

    pub async fn send_auth_request(&self, user_id: &UserId, auth_request_uuid: &str, device: &Device, conn: &DbConn) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let data = create_update(
            vec![("Id".into(), auth_request_uuid.to_owned().into()), ("UserId".into(), user_id.to_string().into())],
            UpdateType::AuthRequest,
            Some(&device.uuid),
        );
        if CONFIG.enable_websocket() {
            self.send_update(user_id, &data);
        }

        if CONFIG.push_enabled() {
            push_auth_request(user_id, auth_request_uuid, device, conn).await;
        }
    }

    pub async fn send_auth_response(
        &self,
        user_id: &UserId,
        auth_request_id: &AuthRequestId,
        device: &Device,
        conn: &DbConn,
    ) {
        // Skip any processing if both WebSockets and Push are not active
        if *NOTIFICATIONS_DISABLED {
            return;
        }
        let data = create_update(
            vec![("Id".into(), auth_request_id.to_string().into()), ("UserId".into(), user_id.to_string().into())],
            UpdateType::AuthRequestResponse,
            Some(&device.uuid),
        );
        if CONFIG.enable_websocket() {
            self.send_update(user_id, &data);
        }

        if CONFIG.push_enabled() {
            push_auth_response(user_id, auth_request_id, device, conn).await;
        }
    }
}

#[derive(Clone)]
pub struct AnonymousWebSocketSubscriptions {
    map: Arc<dashmap::DashMap<String, Vec<UserSenders>>>,
    connections: Arc<dashmap::DashMap<IpAddr, u32>>,
}

impl AnonymousWebSocketSubscriptions {
    /// Takes a connection slot for this address, returns false when it already reached the limit.
    fn try_reserve(&self, addr: IpAddr) -> bool {
        let mut count = self.connections.entry(addr).or_insert(0);
        if *count >= MAX_ANONYMOUS_CONNECTIONS_PER_IP {
            return false;
        }
        *count += 1;
        true
    }

    /// Releases a slot taken by `try_reserve`.
    fn release(&self, addr: IpAddr) {
        let empty = self.connections.get_mut(&addr).is_some_and(|mut c| {
            *c = c.saturating_sub(1);
            *c == 0
        });

        // Only remove once the guard above is dropped, otherwise this deadlocks.
        if empty {
            self.connections.remove_if(&addr, |_, count| *count == 0);
        }
    }

    fn send_update(&self, token: &str, data: &Bytes) {
        // Clone the senders so the map isn't kept locked while sending.
        let senders = self.map.get(token).map_or_default(|v| v.clone());
        let stalled = queue_update(&senders, data);
        if !stalled.is_empty() {
            warn!("Dropping {} anonymous WS connection(s) that stopped reading updates", stalled.len());
            if let Some(mut entry) = self.map.get_mut(token) {
                entry.retain(|(uuid, _)| !stalled.contains(uuid));
            }
        }
    }

    pub fn send_auth_response(&self, user_id: &UserId, auth_request_id: &AuthRequestId) {
        if !CONFIG.enable_websocket() {
            return;
        }
        let data = create_anonymous_update(
            vec![("Id".into(), auth_request_id.to_string().into()), ("UserId".into(), user_id.to_string().into())],
            UpdateType::AuthRequestResponse,
            user_id,
        );
        self.send_update(auth_request_id, &data);
    }
}

/* Message Structure
[
    1, // MessageType.Invocation
    {}, // Headers (map)
    null, // InvocationId
    "ReceiveMessage", // Target
    [ // Arguments
        {
            "ContextId": acting_device_id || Nil,
            "Type": ut as i32,
            "Payload": {}
        }
    ]
]
*/
fn create_update(payload: Vec<(Value, Value)>, ut: UpdateType, acting_device_id: Option<&DeviceId>) -> Bytes {
    use rmpv::Value as V;

    let value = V::Array(vec![
        1.into(),
        V::Map(vec![]),
        V::Nil,
        "ReceiveMessage".into(),
        V::Array(vec![V::Map(vec![
            ("ContextId".into(), acting_device_id.map_or(V::Nil, |v| v.to_string().into())),
            ("Type".into(), (ut as i32).into()),
            ("Payload".into(), payload.into()),
        ])]),
    ]);

    serialize(&value)
}

// Follows upstream's `SyncPolicyPushNotification`, with the fields Vaultwarden stores.
// `Data` is sent as the raw string, like upstream's policy entity does.
// No acting device: upstream does not exclude it either, so the client which changed the policy syncs too.
fn create_policy_update(policy: &OrgPolicy) -> Bytes {
    use rmpv::Value as V;

    create_update(
        vec![
            ("OrganizationId".into(), policy.org_uuid.to_string().into()),
            (
                "Policy".into(),
                V::Map(vec![
                    ("Id".into(), policy.uuid.as_ref().as_str().into()),
                    ("OrganizationId".into(), policy.org_uuid.to_string().into()),
                    ("Type".into(), policy.atype.into()),
                    ("Data".into(), policy.notification_data().map_or(V::Nil, Into::into)),
                    ("Enabled".into(), policy.enabled.into()),
                    ("RevisionDate".into(), serialize_date(policy.revision_date)),
                ]),
            ),
        ],
        UpdateType::SyncPolicy,
        None,
    )
}

fn create_anonymous_update(payload: Vec<(Value, Value)>, ut: UpdateType, user_id: &UserId) -> Bytes {
    use rmpv::Value as V;

    let value = V::Array(vec![
        1.into(),
        V::Map(vec![]),
        V::Nil,
        // This word is misspelled, but upstream has this too
        // https://github.com/bitwarden/server/blob/dff9f1cf538198819911cf2c20f8cda3307701c5/src/Notifications/HubHelpers.cs#L86
        // https://github.com/bitwarden/clients/blob/9612a4ac45063e372a6fbe87eb253c7cb3c588fb/libs/common/src/auth/services/anonymous-hub.service.ts#L45
        "AuthRequestResponseRecieved".into(),
        V::Array(vec![V::Map(vec![
            ("Type".into(), (ut as i32).into()),
            ("Payload".into(), payload.into()),
            ("UserId".into(), user_id.to_string().into()),
        ])]),
    ]);

    serialize(&value)
}

/// Why a logout was pushed, absent for a plain one.
///
/// Ref: <https://github.com/bitwarden/server/blob/9030c42bf7d8f9ac2ff9fee85c39588d5eb81499/src/Core/Enums/PushNotificationLogOutReason.cs#L3-L7>
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum LogOutReason {
    KdfChange = 0,
    KeyRotation = 1,
}

// https://github.com/bitwarden/server/blob/375af7c43b10d9da03525d41452f95de3f921541/src/Core/Enums/PushType.cs
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum UpdateType {
    SyncCipherUpdate = 0,
    SyncCipherCreate = 1,
    SyncLoginDelete = 2,
    SyncFolderDelete = 3,
    SyncCiphers = 4,

    SyncVault = 5,
    SyncOrgKeys = 6,
    SyncFolderCreate = 7,
    SyncFolderUpdate = 8,
    // SyncCipherDelete = 9, // Redirects to `SyncLoginDelete` on upstream
    SyncSettings = 10,

    LogOut = 11,

    SyncSendCreate = 12,
    SyncSendUpdate = 13,
    SyncSendDelete = 14,

    AuthRequest = 15,
    AuthRequestResponse = 16,

    // SyncOrganizations = 17, // Not supported
    // SyncOrganizationStatusChanged = 18, // Not supported
    // SyncOrganizationCollectionSettingChanged = 19, // Not supported

    // Notification = 20, // Not supported
    // NotificationStatus = 21, // Not supported

    // RefreshSecurityTasks = 22, // Not supported

    // Upstream calls this `PolicyChanged`, the clients call it `SyncPolicy`
    SyncPolicy = 25,

    None = 100,
}

pub type Notify<'a> = &'a rocket::State<Arc<WebSocketUsers>>;
pub type AnonymousNotify<'a> = &'a rocket::State<Arc<AnonymousWebSocketSubscriptions>>;

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc::channel;

    use super::*;

    #[test]
    fn stalled_connection_is_dropped_and_the_others_get_the_update() {
        let users = WebSocketUsers {
            map: Arc::new(dashmap::DashMap::new()),
        };
        let user_id = UserId::from(String::from("4ff0f0a4-0aa4-4c1d-9d43-1f2bd4d5e8b1"));
        let (stalled_tx, _stalled_rx) = channel(1);
        stalled_tx.try_send(Message::binary(vec![0])).unwrap();
        let (active_tx, mut active_rx) = channel(1);
        let active_uuid = uuid::Uuid::new_v4();
        users.map.insert(user_id.to_string(), vec![(uuid::Uuid::new_v4(), stalled_tx), (active_uuid, active_tx)]);

        users.send_update(&user_id, &Bytes::from_static(b"update"));

        assert!(active_rx.try_recv().is_ok());
        let remaining: Vec<_> = users.map.get(user_id.as_ref()).unwrap().iter().map(|(uuid, _)| *uuid).collect();
        assert_eq!(remaining, [active_uuid]);
    }
}
