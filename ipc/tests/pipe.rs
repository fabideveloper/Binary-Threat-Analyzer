use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use bta_ipc::{
    ClientEvent, ClientId, ClientOptions, DisconnectReason, Handler, MAX_MESSAGE_LEN, PipeClient, PipeServer,
    ServerOptions, ServerTrust,
};
use serde_json::{Value, json};

const TIMEOUT: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(300);

fn pipe_name() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    format!(r"\\.\pipe\bta-ipc-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))
}

#[derive(Debug)]
enum ServerEvent {
    Connected(ClientId),
    Message(ClientId, Value),
    Disconnected(ClientId, String),
}

/// Reports every callback and answers `{"type":"echo"}` with the request id and the client id.
struct Recorder {
    events: Sender<ServerEvent>,
    greeting: Option<Value>,
}

impl Handler for Recorder {
    fn on_message(&self, client: ClientId, message: Value) -> Option<Value> {
        let reply = (message["type"] == "echo")
            .then(|| json!({"type": "echo", "id": message["id"].clone(), "client": client.to_string()}));
        let _ = self.events.send(ServerEvent::Message(client, message));
        reply
    }

    fn on_connect(&self, client: ClientId) -> Option<Value> {
        let _ = self.events.send(ServerEvent::Connected(client));
        self.greeting.clone()
    }

    fn on_disconnect(&self, client: ClientId, reason: &DisconnectReason) {
        let _ = self.events.send(ServerEvent::Disconnected(client, format!("{reason:?}")));
    }
}

struct TestServer {
    server: PipeServer,
    events: Receiver<ServerEvent>,
}

impl TestServer {
    fn start(name: &str) -> Self {
        Self::start_with(name, 16, None)
    }

    fn start_with(name: &str, max_clients: usize, greeting: Option<Value>) -> Self {
        let (sender, events) = mpsc::channel();
        let options = ServerOptions { pipe_name: name.to_owned(), max_clients };
        let server = PipeServer::start(options, Recorder { events: sender, greeting }).expect("server starts");
        Self { server, events }
    }

    fn next(&self) -> ServerEvent {
        self.events.recv_timeout(TIMEOUT).expect("server event in time")
    }

    fn expect_connected(&self) -> ClientId {
        match self.next() {
            ServerEvent::Connected(client) => client,
            other => panic!("expected a connection, got {other:?}"),
        }
    }

    fn expect_message(&self) -> (ClientId, Value) {
        match self.next() {
            ServerEvent::Message(client, message) => (client, message),
            other => panic!("expected a message, got {other:?}"),
        }
    }

    fn expect_disconnected(&self) -> (ClientId, String) {
        match self.next() {
            ServerEvent::Disconnected(client, reason) => (client, reason),
            other => panic!("expected a disconnect, got {other:?}"),
        }
    }

    fn expect_quiet(&self) {
        match self.events.recv_timeout(QUIET) {
            Err(RecvTimeoutError::Timeout) => {}
            other => panic!("expected no server event, got {other:?}"),
        }
    }

    /// One client leaving and another arriving are reported by different threads, in either order.
    fn disconnect_and_connect(&self) -> ((ClientId, String), ClientId) {
        let (mut gone, mut arrived) = (None, None);
        while gone.is_none() || arrived.is_none() {
            match self.next() {
                ServerEvent::Disconnected(client, reason) if gone.is_none() => gone = Some((client, reason)),
                ServerEvent::Connected(client) if arrived.is_none() => arrived = Some(client),
                other => panic!("expected one disconnect and one connection, got {other:?}"),
            }
        }
        (gone.unwrap(), arrived.unwrap())
    }
}

struct TestClient {
    client: PipeClient,
    events: Receiver<ClientEvent>,
}

impl TestClient {
    fn start(name: &str) -> Self {
        Self::start_trusting(name, ServerTrust::PrivilegedOrCurrentUser)
    }

    fn start_trusting(name: &str, trust: ServerTrust) -> Self {
        let options = ClientOptions {
            pipe_name: name.to_owned(),
            trust,
            retry_min: Duration::from_millis(10),
            retry_max: Duration::from_millis(100),
        };
        let (sender, events) = mpsc::channel();
        let client = PipeClient::start(options, move |event| {
            let _ = sender.send(event);
        })
        .expect("client starts");
        Self { client, events }
    }

    fn next(&self) -> ClientEvent {
        self.events.recv_timeout(TIMEOUT).expect("client event in time")
    }

    fn expect_connected(&self) {
        match self.next() {
            ClientEvent::Connected => {}
            other => panic!("expected Connected, got {other:?}"),
        }
    }

    fn expect_message(&self) -> Value {
        match self.next() {
            ClientEvent::Message(message) => message,
            other => panic!("expected a message, got {other:?}"),
        }
    }

    fn expect_disconnected(&self) -> DisconnectReason {
        match self.next() {
            ClientEvent::Disconnected(reason) => reason,
            other => panic!("expected Disconnected, got {other:?}"),
        }
    }

    fn expect_quiet(&self) {
        match self.events.recv_timeout(QUIET) {
            Err(RecvTimeoutError::Timeout) => {}
            other => panic!("expected no client event, got {other:?}"),
        }
    }

    /// Stops the client and returns the events it reported on the way out.
    fn stop(self) -> Vec<ClientEvent> {
        self.client.stop();
        self.events.try_iter().collect()
    }
}

/// Server plus two connected clients, with the server-side id of each.
fn two_clients(name: &str) -> (TestServer, TestClient, ClientId, TestClient, ClientId) {
    let server = TestServer::start(name);
    let a = TestClient::start(name);
    a.expect_connected();
    let a_id = server.expect_connected();
    let b = TestClient::start(name);
    b.expect_connected();
    let b_id = server.expect_connected();
    (server, a, a_id, b, b_id)
}

#[test]
fn broadcast_reaches_every_client() {
    let name = pipe_name();
    let (server, a, a_id, b, b_id) = two_clients(&name);
    assert_ne!(a_id, b_id);
    assert_eq!(server.server.handle().clients(), vec![a_id.min(b_id), a_id.max(b_id)]);

    let alert = json!({"type": "alert", "text": "line one\nline two", "n": 1});
    assert_eq!(server.server.handle().broadcast(&alert).unwrap(), 2);
    assert_eq!(a.expect_message(), alert);
    assert_eq!(b.expect_message(), alert);
}

#[test]
fn replies_go_only_to_the_requesting_client() {
    let name = pipe_name();
    let (server, a, a_id, b, _) = two_clients(&name);

    a.client.send(&json!({"type": "echo", "id": 41})).unwrap();
    let reply = a.expect_message();
    assert_eq!(reply, json!({"type": "echo", "id": 41, "client": a_id.to_string()}));
    let (from, request) = server.expect_message();
    assert_eq!((from, request), (a_id, json!({"type": "echo", "id": 41})));
    b.expect_quiet();
}

#[test]
fn send_to_and_disconnect_target_one_client() {
    let name = pipe_name();
    let (server, a, a_id, b, b_id) = two_clients(&name);
    let handle = server.server.handle();

    handle.send_to(b_id, &json!({"type": "private"})).unwrap();
    assert_eq!(b.expect_message(), json!({"type": "private"}));
    a.expect_quiet();

    assert!(handle.disconnect(a_id));
    assert!(matches!(a.expect_disconnected(), DisconnectReason::PeerClosed));
    a.expect_connected();
    let (gone, new_id) = server.disconnect_and_connect();
    assert_eq!(gone, (a_id, "Stopped".to_owned()));
    assert!(new_id > b_id, "ids are never reused");
    assert_eq!(handle.send_to(a_id, &json!({})).unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert!(!handle.disconnect(a_id));
}

#[test]
fn client_disconnect_is_reported_and_others_keep_working() {
    let name = pipe_name();
    let (server, a, a_id, b, b_id) = two_clients(&name);

    let events = a.stop();
    assert!(
        matches!(events.last(), Some(ClientEvent::Disconnected(DisconnectReason::Stopped))),
        "client reports its own stop: {events:?}"
    );
    assert_eq!(server.expect_disconnected(), (a_id, "PeerClosed".to_owned()));
    assert_eq!(server.server.handle().clients(), vec![b_id]);

    assert_eq!(server.server.handle().broadcast(&json!({"type": "still-here"})).unwrap(), 1);
    assert_eq!(b.expect_message(), json!({"type": "still-here"}));
}

#[test]
fn shutdown_disconnects_clients_and_they_reconnect_to_a_new_server() {
    let name = pipe_name();
    let (server, a, _, b, _) = two_clients(&name);

    server.server.shutdown();
    assert!(matches!(a.expect_disconnected(), DisconnectReason::PeerClosed));
    assert!(matches!(b.expect_disconnected(), DisconnectReason::PeerClosed));
    assert!(!a.client.is_connected());
    assert_eq!(a.client.send(&json!({"type": "ping"})).unwrap_err().kind(), io::ErrorKind::NotConnected);

    let server = TestServer::start(&name);
    a.expect_connected();
    b.expect_connected();
    server.expect_connected();
    server.expect_connected();
    assert!(a.client.is_connected());
    assert_eq!(server.server.handle().broadcast(&json!({"type": "back"})).unwrap(), 2);
    assert_eq!(a.expect_message(), json!({"type": "back"}));
    assert_eq!(b.expect_message(), json!({"type": "back"}));
}

#[test]
fn shutdown_delivers_messages_queued_before_it() {
    let name = pipe_name();
    let (server, a, _, b, _) = two_clients(&name);

    let handle = server.server.handle().clone();
    for n in 0..50 {
        handle.broadcast(&json!({"type": "bye", "n": n})).unwrap();
    }
    server.server.shutdown();
    for client in [&a, &b] {
        for n in 0..50 {
            assert_eq!(client.expect_message(), json!({"type": "bye", "n": n}));
        }
        assert!(matches!(client.expect_disconnected(), DisconnectReason::PeerClosed));
    }
    assert_eq!(handle.broadcast(&json!({})).unwrap(), 0, "a handle outliving the server reaches no one");
}

#[test]
fn greeting_from_on_connect_arrives_first() {
    let name = pipe_name();
    let server = TestServer::start_with(&name, 16, Some(json!({"type": "hello"})));
    let a = TestClient::start(&name);
    a.expect_connected();
    server.expect_connected();
    assert_eq!(a.expect_message(), json!({"type": "hello"}));
}

#[test]
fn a_second_server_cannot_claim_the_same_name() {
    let name = pipe_name();
    let _first = TestServer::start(&name);
    let options = ServerOptions { pipe_name: name, ..Default::default() };
    let Err(error) = PipeServer::start(options, |_, _| None) else {
        panic!("second server started on a name already in use");
    };
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
}

#[test]
fn heavy_traffic_in_both_directions_keeps_order() {
    let name = pipe_name();
    let (server, a, _, _b, _) = two_clients(&name);
    const COUNT: u64 = 2000;

    let handle = server.server.handle().clone();
    let broadcaster = thread::spawn(move || {
        for n in 0..COUNT {
            handle.broadcast(&json!({"type": "tick", "n": n, "pad": "x".repeat(200)})).unwrap();
        }
    });
    for n in 0..COUNT {
        a.client.send(&json!({"type": "echo", "id": n, "pad": "y".repeat(200)})).unwrap();
    }
    broadcaster.join().unwrap();

    let (mut next_tick, mut next_echo) = (0, 0);
    while next_tick < COUNT || next_echo < COUNT {
        let message = a.expect_message();
        match message["type"].as_str() {
            Some("tick") => {
                assert_eq!(message["n"], next_tick);
                next_tick += 1;
            }
            Some("echo") => {
                assert_eq!(message["id"], next_echo);
                next_echo += 1;
            }
            _ => panic!("unexpected {message}"),
        }
    }
}

#[test]
fn oversized_messages_are_refused_before_sending() {
    let name = pipe_name();
    let (server, a, _, _b, _) = two_clients(&name);
    let huge = "x".repeat(MAX_MESSAGE_LEN);
    assert_eq!(a.client.send(&huge).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(server.server.handle().broadcast(&huge).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    let just_fits = "x".repeat(MAX_MESSAGE_LEN - 2);
    a.client.send(&just_fits).unwrap();
    assert_eq!(server.expect_message().1, json!(just_fits));
}

#[test]
fn clients_breaking_the_protocol_are_dropped() {
    let name = pipe_name();
    let server = TestServer::start(&name);

    let mut raw = OpenOptions::new().read(true).write(true).open(&name).unwrap();
    let id = server.expect_connected();
    raw.write_all(b"{\"type\":\"ok\"}\nnot json\n").unwrap();
    assert_eq!(server.expect_message(), (id, json!({"type": "ok"})));
    let (gone, reason) = server.expect_disconnected();
    assert_eq!(gone, id);
    assert!(reason.starts_with("Protocol"), "{reason}");
    assert_eq!(raw.read(&mut [0; 16]).unwrap(), 0, "server closed the pipe");

    let mut raw = OpenOptions::new().read(true).write(true).open(&name).unwrap();
    let id = server.expect_connected();
    let chunk = vec![b'x'; 1024 * 1024];
    for _ in 0..5 {
        if raw.write_all(&chunk).is_err() {
            break;
        }
    }
    let (gone, reason) = server.expect_disconnected();
    assert_eq!(gone, id);
    assert!(reason.contains("exceeds"), "{reason}");
}

#[test]
fn max_clients_turns_extra_connections_away_until_a_slot_frees() {
    let name = pipe_name();
    let server = TestServer::start_with(&name, 1, None);
    let a = TestClient::start(&name);
    a.expect_connected();
    server.expect_connected();

    let b = TestClient::start(&name);
    thread::sleep(QUIET);
    server.expect_quiet();
    assert_eq!(server.server.handle().client_count(), 1);

    a.stop();
    let (_, b_id) = server.disconnect_and_connect();
    assert_eq!(server.server.handle().clients(), vec![b_id]);
    server.server.handle().broadcast(&json!({"type": "welcome"})).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    loop {
        assert!(Instant::now() < deadline, "b never got the broadcast");
        if let ClientEvent::Message(message) = b.next() {
            assert_eq!(message, json!({"type": "welcome"}));
            break;
        }
    }
}

#[test]
fn untrusted_pipe_owner_is_rejected() {
    if is_elevated() {
        eprintln!("skipped: elevated processes create pipes owned by Administrators, which is trusted");
        return;
    }
    let name = pipe_name();
    let _server = TestServer::start(&name);
    let client = TestClient::start_trusting(&name, ServerTrust::Privileged);
    for _ in 0..2 {
        match client.next() {
            ClientEvent::Rejected(error) => {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                assert!(error.to_string().contains("S-1-5-21-"), "names the owning account: {error}");
            }
            other => panic!("expected Rejected, got {other:?}"),
        }
    }
    assert!(!client.client.is_connected());
    assert_eq!(client.client.send(&json!({})).unwrap_err().kind(), io::ErrorKind::NotConnected);
}

#[test]
fn clients_that_leave_before_being_accepted_do_not_block_others() {
    let name = pipe_name();
    let _server = TestServer::start(&name);
    let rejected = TestClient::start_trusting(&name, ServerTrust::Privileged);
    for _ in 0..100 {
        if let Ok(raw) = OpenOptions::new().read(true).write(true).open(&name) {
            drop(raw);
        }
    }
    let client = TestClient::start(&name);
    client.expect_connected();
    client.client.send(&json!({"type": "echo", "id": 1})).unwrap();
    assert_eq!(client.expect_message()["id"], 1);
    assert!(matches!(rejected.next(), ClientEvent::Rejected(_)));
}

#[test]
fn pipe_carries_the_intended_security_descriptor() {
    let name = pipe_name();
    let _server = TestServer::start(&name);
    let raw = OpenOptions::new().read(true).write(true).open(&name).unwrap();
    let sddl = dacl_sddl(raw.as_raw_handle());
    assert!(sddl.starts_with("D:P"), "DACL is protected from inheritance: {sddl}");
    assert!(sddl.contains("(A;;0x12019b;;;IU)"), "users may read and write but not create instances: {sddl}");
    for ace in ["(A;;FA;;;SY)", "(A;;FA;;;BA)", "(A;;FA;;;OW)"] {
        assert!(sddl.contains(ace), "missing {ace}: {sddl}");
    }
    assert_eq!(sddl.matches("(A;").count(), 4, "no other grants: {sddl}");
}

fn dacl_sddl(handle: std::os::windows::io::RawHandle) -> String {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

    let mut descriptor = null_mut();
    // SAFETY: valid pipe handle with READ_CONTROL; the descriptor is freed below.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    assert_eq!(status, 0, "GetSecurityInfo failed");
    let mut text = null_mut();
    // SAFETY: `descriptor` came from GetSecurityInfo; `text` is freed below.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            null_mut(),
        )
    };
    assert_ne!(ok, 0, "conversion to SDDL failed");
    // SAFETY: `text` is NUL-terminated.
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    // SAFETY: `len` units were just read.
    let sddl = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    // SAFETY: both blocks were allocated with LocalAlloc by the calls above.
    unsafe {
        LocalFree(text.cast());
        LocalFree(descriptor);
    }
    sddl
}

fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = null_mut();
    // SAFETY: current-process pseudo handle; `token` is closed below.
    assert_ne!(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }, 0);
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0;
    // SAFETY: `elevation` is a TOKEN_ELEVATION of the size passed.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    };
    // SAFETY: opened above.
    unsafe { CloseHandle(token) };
    ok != 0 && elevation.TokenIsElevated != 0
}

