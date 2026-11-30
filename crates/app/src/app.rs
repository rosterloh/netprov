use crate::{
    MAIN_CSS,
    dashboard::{Dashboard, count_of, focus_mounted},
    operations::{
        ConnectFailure, DeviceSnapshot, DeviceSummary, SharedClient, connect_device,
        disconnect_device, scan_ble_devices,
    },
    settings,
};
use dioxus::prelude::*;
use netprov_sdk::PEER_ID_HINT;
use std::cell::Cell;
use std::rc::Rc;
const MIN_WINDOW_HEIGHT: f64 = 600.0;
const SCREEN_MARGIN: f64 = 80.0;

fn target_window_height(content_height: f64, screen_height: f64) -> f64 {
    content_height.clamp(
        MIN_WINDOW_HEIGHT,
        (screen_height - SCREEN_MARGIN).max(MIN_WINDOW_HEIGHT),
    )
}

/// Tells a resize the user made from one this app asked for, so the window
/// stops following its content once the user has chosen a height.
#[derive(Default)]
struct AutoResize {
    requested: Cell<bool>,
    last_height: Cell<Option<f64>>,
    manual: Cell<bool>,
}

impl AutoResize {
    fn on_resized(&self, height: f64) {
        let ours = self.requested.replace(false);
        let changed = self
            .last_height
            .get()
            .is_some_and(|last| (height - last).abs() >= 2.0);
        if !ours && changed {
            self.manual.set(true);
        }
        self.last_height.set(Some(height));
    }
}

#[derive(Clone, PartialEq)]
enum ScanState {
    Idle,
    Scanning,
    Complete,
    Failed(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ConnectionPhase {
    #[default]
    Discovery,
    Connecting,
    Connected,
    Disconnecting,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ConnectedDevice {
    peer_id: String,
    label: String,
    detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ConnectionLifecycle {
    phase: ConnectionPhase,
    target: Option<ConnectedDevice>,
    error: Option<String>,
}

impl ConnectionLifecycle {
    fn begin_connect(&mut self, target: ConnectedDevice) {
        self.phase = ConnectionPhase::Connecting;
        self.target = Some(target);
        self.error = None;
    }

    fn connect_succeeded(&mut self) {
        self.phase = ConnectionPhase::Connected;
    }

    fn connect_failed(&mut self, error: String) {
        self.phase = ConnectionPhase::Discovery;
        self.target = None;
        self.error = Some(error);
    }

    fn begin_disconnect(&mut self) -> bool {
        if self.phase != ConnectionPhase::Connected {
            return false;
        }
        self.phase = ConnectionPhase::Disconnecting;
        self.error = None;
        true
    }

    fn finish_disconnect(&mut self, result: Result<(), String>) -> bool {
        match result {
            Ok(()) => {
                self.phase = ConnectionPhase::Discovery;
                self.target = None;
                self.error = None;
                true
            }
            Err(error) => {
                self.phase = ConnectionPhase::Connected;
                self.error = Some(error);
                false
            }
        }
    }

    fn discovery_enabled(&self) -> bool {
        self.phase == ConnectionPhase::Discovery
    }
}

fn discovery_operation_allowed(lifecycle: &ConnectionLifecycle, scan_state: &ScanState) -> bool {
    lifecycle.discovery_enabled() && !matches!(scan_state, ScanState::Scanning)
}

fn capture_connected_device(peer: &str, selected: Option<&DeviceSummary>) -> ConnectedDevice {
    let peer_id = peer.trim().to_string();
    match selected.filter(|device| device.id == peer_id) {
        Some(device) => ConnectedDevice {
            peer_id,
            label: device.label.clone(),
            detail: format!("{} · {}", device.detail, device.id),
        },
        None => ConnectedDevice {
            detail: peer_id.clone(),
            peer_id,
            label: "Netprov device".into(),
        },
    }
}

fn allow_window_close(window: &dioxus::desktop::DesktopContext) {
    window.set_close_behavior(dioxus::desktop::WindowCloseBehaviour::WindowCloses);
    window.close();
}

/// Shared by the "Scan again" button and the mount-time scan, so both honour
/// the same `discovery_operation_allowed` gate.
fn begin_scan(
    lifecycle: Signal<ConnectionLifecycle>,
    mut scan_state: Signal<ScanState>,
    mut devices: Signal<Vec<DeviceSummary>>,
    mut selected_device: Signal<Option<DeviceSummary>>,
    peer: Signal<String>,
) {
    if !discovery_operation_allowed(&lifecycle(), &scan_state()) {
        return;
    }
    scan_state.set(ScanState::Scanning);
    devices.set(Vec::new());
    selected_device.set(None);
    spawn(async move {
        match scan_ble_devices().await {
            Ok(found) => {
                // Reselect the device the peer field already names, so the
                // Connect target is visible in the list.
                let wanted = peer.peek().trim().to_string();
                selected_device.set(found.iter().find(|device| device.id == wanted).cloned());
                devices.set(found);
                scan_state.set(ScanState::Complete);
            }
            Err(err) => scan_state.set(ScanState::Failed(err)),
        }
    });
}

fn begin_disconnect(
    mut lifecycle: Signal<ConnectionLifecycle>,
    mut client: Signal<Option<SharedClient>>,
    mut snapshot: Signal<Option<DeviceSnapshot>>,
    mut close_requested: Signal<bool>,
    window: dioxus::desktop::DesktopContext,
) -> bool {
    let Some(active_client) = client() else {
        return false;
    };
    if !lifecycle.with_mut(ConnectionLifecycle::begin_disconnect) {
        return false;
    }

    spawn(async move {
        let result = disconnect_device(active_client).await;
        if result.is_ok() {
            client.set(None);
            snapshot.set(None);
        }
        let disconnected = lifecycle.with_mut(|lifecycle| lifecycle.finish_disconnect(result));
        if close_requested() {
            close_requested.set(false);
            if disconnected {
                allow_window_close(&window);
            } else {
                window.set_visible(true);
            }
        }
    });
    true
}

#[component]
pub(crate) fn App() -> Element {
    let stored = use_hook(settings::load);
    let mut peer = use_signal(|| stored.peer.clone());
    let mut key_path = use_signal(|| stored.key_path.clone());
    let mut last_used = use_signal(|| stored.peer.clone());
    let scan_state = use_signal(|| ScanState::Idle);
    let devices = use_signal(Vec::<DeviceSummary>::new);
    let mut client = use_signal(|| None::<SharedClient>);
    let mut snapshot = use_signal(|| None::<DeviceSnapshot>);
    let mut selected_device = use_signal(|| None::<DeviceSummary>);
    let mut lifecycle = use_signal(ConnectionLifecycle::default);
    let mut close_requested = use_signal(|| false);
    let mut key_input_element = use_signal(|| None::<Rc<MountedData>>);
    let mut focus_key_field = use_signal(|| false);
    // One stat per edit, and again after each connection attempt (the phase
    // read), so a key copied into place between attempts is noticed.
    let key_file_found = use_memo(move || {
        let _ = lifecycle.read().phase;
        std::path::Path::new(&key_path()).is_file()
    });
    let window = dioxus::desktop::use_window();
    let auto_resize = use_hook(|| Rc::new(AutoResize::default()));

    let resize_window = window.clone();
    let resize_state = auto_resize.clone();
    use_future(move || {
        let resize_window = resize_window.clone();
        let resize_state = resize_state.clone();
        async move {
            let mut measurements = document::eval(
                r#"
            const header = document.querySelector('.app-header');
            const app = document.querySelector('#app');
            const report = () => dioxus.send(Math.ceil(
                header.getBoundingClientRect().height + app.scrollHeight
            ));
            const observer = new ResizeObserver(report);
            observer.observe(header);
            observer.observe(app);
            report();
            await new Promise(() => {});
            "#,
            );

            while let Ok(content_height) = measurements.recv::<f64>().await {
                // Once the user has resized by hand, their size wins.
                if resize_state.manual.get() {
                    break;
                }
                if resize_window.is_maximized() || resize_window.fullscreen().is_some() {
                    continue;
                }
                let scale = resize_window.scale_factor();
                let current = resize_window.inner_size().to_logical::<f64>(scale);
                let screen_height = resize_window
                    .current_monitor()
                    .map(|monitor| monitor.size().to_logical::<f64>(scale).height)
                    .unwrap_or(current.height + SCREEN_MARGIN);
                let height = target_window_height(content_height, screen_height);
                if (current.height - height).abs() >= 1.0 {
                    resize_state.requested.set(true);
                    resize_window.set_inner_size(dioxus::desktop::tao::dpi::LogicalSize::new(
                        current.width,
                        height,
                    ));
                }
            }
        }
    });

    let close_window = window.clone();
    let _close_handler = dioxus::desktop::use_wry_event_handler(move |event, _| {
        if let dioxus::desktop::tao::event::Event::WindowEvent {
            event: dioxus::desktop::WindowEvent::Resized(size),
            ..
        } = event
        {
            // Maximising and restoring is not a chosen height.
            if !close_window.is_maximized() && close_window.fullscreen().is_none() {
                let scale = close_window.scale_factor();
                auto_resize.on_resized(size.to_logical::<f64>(scale).height);
            }
            return;
        }
        if !matches!(
            event,
            dioxus::desktop::tao::event::Event::WindowEvent {
                event: dioxus::desktop::WindowEvent::CloseRequested,
                ..
            }
        ) {
            return;
        }

        match lifecycle().phase {
            ConnectionPhase::Discovery => {
                close_window.set_close_behavior(dioxus::desktop::WindowCloseBehaviour::WindowCloses)
            }
            ConnectionPhase::Connecting => close_requested.set(true),
            ConnectionPhase::Connected => {
                close_requested.set(true);
                if !begin_disconnect(
                    lifecycle,
                    client,
                    snapshot,
                    close_requested,
                    close_window.clone(),
                ) {
                    close_requested.set(false);
                    close_window
                        .set_close_behavior(dioxus::desktop::WindowCloseBehaviour::WindowCloses);
                }
            }
            ConnectionPhase::Disconnecting => close_requested.set(true),
        }
    });

    use_drop(move || {
        if let Some(active_client) = client.peek().as_ref().cloned() {
            dioxus::dioxus_core::spawn_forever(async move {
                let _ = disconnect_device(active_client).await;
            });
        }
    });

    // After a key failure the field is disabled until the phase is back to
    // discovery, so the focus has to wait for that render.
    use_effect(move || {
        if focus_key_field() && lifecycle.read().phase == ConnectionPhase::Discovery {
            focus_key_field.set(false);
            focus_mounted(key_input_element.cloned());
        }
    });

    let current_peer = peer();
    let current_key_path = key_path();
    let key_found = key_file_found();
    let devices_view = devices();
    let scan_state_view = scan_state();
    let client_view = client();
    let snapshot_view = snapshot();
    let selected_device_view = selected_device();
    let last_used_view = last_used();
    let trimmed_peer = current_peer.trim();
    let selected_peer = (!trimmed_peer.is_empty()).then(|| trimmed_peer.to_string());
    let connect_target = match selected_device_view
        .as_ref()
        .filter(|device| device.id == trimmed_peer)
    {
        Some(device) => device.label.clone(),
        None if !trimmed_peer.is_empty() && trimmed_peer == last_used_view.trim() => {
            "last used device".to_string()
        }
        None => "device".to_string(),
    };
    let last_used_prop =
        (!last_used_view.trim().is_empty()).then(|| last_used_view.trim().to_string());
    let lifecycle_view = lifecycle();
    let connection_error_view = lifecycle_view.error.clone();
    let is_connecting = lifecycle_view.phase == ConnectionPhase::Connecting;
    let is_disconnecting = lifecycle_view.phase == ConnectionPhase::Disconnecting;
    let discovery_enabled = lifecycle_view.discovery_enabled();
    let is_scanning = matches!(scan_state_view, ScanState::Scanning);
    let can_connect = discovery_enabled && !is_scanning && !trimmed_peer.is_empty();
    let scan_line_class = match &scan_state_view {
        ScanState::Scanning => "scan-line scanning",
        ScanState::Failed(_) => "scan-line failed",
        ScanState::Complete if !devices_view.is_empty() => "scan-line found",
        _ => "scan-line",
    };
    let empty_message = match &scan_state_view {
        ScanState::Idle => "Scan to find nearby Netprov devices.",
        ScanState::Scanning => "Looking for nearby devices…",
        ScanState::Complete => {
            "Check that Bluetooth is on and that the device is powered and within range, then scan again."
        }
        ScanState::Failed(_) => {
            "Check that Bluetooth is on and that this app is allowed to use it, then scan again."
        }
    };
    let connected_device_name = lifecycle_view
        .target
        .as_ref()
        .map(|target| target.label.clone())
        .unwrap_or_else(|| "Netprov device".to_string());
    let connected_device_detail = lifecycle_view
        .target
        .as_ref()
        .map(|target| target.detail.clone())
        .unwrap_or_default();

    let scan = move |_| begin_scan(lifecycle, scan_state, devices, selected_device, peer);

    // Scan once on mount: the first thing a user wants is the device list, and
    // "Scan again" only reads as "again" if a scan already happened.
    use_future(
        move || async move { begin_scan(lifecycle, scan_state, devices, selected_device, peer) },
    );

    let connect_window = window.clone();
    let connect = use_callback(move |()| {
        let peer_value = peer();
        let key_path_value = key_path();
        if !discovery_operation_allowed(&lifecycle(), &scan_state()) || peer_value.trim().is_empty()
        {
            return;
        }
        lifecycle.with_mut(|lifecycle| {
            lifecycle.begin_connect(capture_connected_device(
                &peer_value,
                selected_device().as_ref(),
            ));
        });
        let connect_window = connect_window.clone();
        // Persisted only on success, so a typo is never what greets the next
        // launch.
        let reusable = (peer_value.clone(), key_path_value.clone());
        spawn(async move {
            match connect_device(peer_value, key_path_value).await {
                Ok((next_client, next_snapshot)) => {
                    settings::save(&reusable.0, &reusable.1);
                    last_used.set(reusable.0.trim().to_string());
                    snapshot.set(Some(next_snapshot));
                    client.set(Some(next_client));
                    lifecycle.with_mut(ConnectionLifecycle::connect_succeeded);
                    if close_requested() {
                        begin_disconnect(
                            lifecycle,
                            client,
                            snapshot,
                            close_requested,
                            connect_window,
                        );
                    }
                }
                Err(err) => {
                    let key_failure = matches!(err, ConnectFailure::KeyFile(_));
                    lifecycle.with_mut(|lifecycle| lifecycle.connect_failed(err.into_message()));
                    if close_requested() {
                        close_requested.set(false);
                        allow_window_close(&connect_window);
                    } else if key_failure {
                        focus_key_field.set(true);
                    }
                }
            }
        });
    });

    let disconnect_window = window;
    let disconnect = move |_| {
        begin_disconnect(
            lifecycle,
            client,
            snapshot,
            close_requested,
            disconnect_window.clone(),
        );
    };

    rsx! {
        document::Stylesheet { href: MAIN_CSS }
        document::Title { "Netprov desktop app" }
        header { class: "app-header",
            span { class: "brand", "netprov" }
            span { class: "header-rule", aria_hidden: "true" }
            p { "Secure network setup over Bluetooth" }
        }
        main { id: "app",
            if client_view.is_none() {
                section {
                    id: "discovery-view",
                    class: "discovery-card",
                    aria_labelledby: "discovery-title",
                    // A form, so Enter in either field connects.
                    form {
                        onsubmit: move |event: FormEvent| {
                            event.prevent_default();
                            connect.call(());
                        },
                    div { class: "section-heading",
                        div {
                            p { class: "eyebrow", "Device setup" }
                            h1 { id: "discovery-title", "Find a device" }
                            p { class: "muted", "Choose the nearby device you want to provision." }
                        }
                        button {
                            class: "secondary",
                            r#type: "button",
                            disabled: !discovery_enabled || is_scanning,
                            onclick: scan,
                            if is_scanning {
                                "Scanning…"
                            } else {
                                "Scan again"
                            }
                        }
                    }

                    div {
                        class: scan_line_class,
                        span { class: "scan-dot", aria_hidden: "true" }
                        ScanStatus { state: scan_state_view, count: devices_view.len() }
                    }

                    DeviceList {
                        devices: devices_view,
                        selected_peer,
                        last_used: last_used_prop,
                        empty_message,
                        disabled: !discovery_enabled,
                        onselect: move |device: DeviceSummary| {
                            peer.set(device.id.clone());
                            selected_device.set(Some(device));
                        },
                        onselect_last: move |id: String| {
                            peer.set(id);
                            selected_device.set(None);
                        },
                        onconnect: move |device: DeviceSummary| {
                            peer.set(device.id.clone());
                            selected_device.set(Some(device));
                            connect.call(());
                        },
                    }

                    details {
                        summary { "Enter a device ID manually" }
                        div { class: "advanced-grid",
                            label {
                                span { "Device ID" }
                                input {
                                    class: "mono",
                                    autocomplete: "off",
                                    spellcheck: "false",
                                    value: "{current_peer}",
                                    placeholder: "{PEER_ID_HINT}",
                                    disabled: !discovery_enabled,
                                    oninput: move |event| {
                                        peer.set(event.value());
                                        selected_device.set(None);
                                    },
                                }
                            }
                        }
                    }

                    // Needed for every connection, so never behind a disclosure.
                    div { class: "field key-field",
                        label { r#for: "key-file", "Device key file" }
                        input {
                            id: "key-file",
                            class: "mono",
                            autocomplete: "off",
                            spellcheck: "false",
                            value: "{current_key_path}",
                            aria_describedby: "key-file-state",
                            aria_invalid: !key_found,
                            disabled: !discovery_enabled,
                            onmounted: move |event| key_input_element.set(Some(event.data())),
                            oninput: move |event| key_path.set(event.value()),
                        }
                        p {
                            id: "key-file-state",
                            class: if key_found { "field-hint" } else { "field-hint missing" },
                            if key_found {
                                "Key file found."
                            } else {
                                "No file at this path. Copy the key from the device, where it is installed at /etc/netprov/key, and enter where you saved it."
                            }
                        }
                    }

                    if let Some(message) = connection_error_view {
                        div { class: "message error", role: "alert", "{message}" }
                    }
                    div { class: "connect-row",
                        button {
                            class: "primary",
                            r#type: "submit",
                            disabled: !can_connect,
                            if is_connecting {
                                "Connecting securely…"
                            } else {
                                "Connect to {connect_target}"
                            }
                        }
                    }
                    }
                }
            } else if snapshot_view.is_some() {
                Dashboard {
                    client,
                    snapshot,
                    device_name: connected_device_name,
                    device_detail: connected_device_detail,
                    disconnecting: is_disconnecting,
                    connection_error: connection_error_view,
                    ondisconnect: disconnect,
                }
            }
        }
    }
}

fn scan_status_message(state: &ScanState, count: usize) -> String {
    match state {
        ScanState::Idle => "Ready to scan for nearby Netprov devices.".into(),
        ScanState::Scanning => "Scanning for nearby Netprov devices…".into(),
        ScanState::Complete => format!("{} found", count_of(count, "device", "devices")),
        ScanState::Failed(message) => format!("Scan failed: {message}"),
    }
}

/// One persistent live region whose text changes: a fresh `role="status"`
/// node per state is often not announced by screen readers.
#[component]
fn ScanStatus(state: ScanState, count: usize) -> Element {
    let message = scan_status_message(&state, count);
    rsx! {
        span { role: "status", "{message}" }
    }
}

#[component]
fn DeviceList(
    devices: Vec<DeviceSummary>,
    selected_peer: Option<String>,
    last_used: Option<String>,
    empty_message: &'static str,
    disabled: bool,
    onselect: EventHandler<DeviceSummary>,
    onselect_last: EventHandler<String>,
    onconnect: EventHandler<DeviceSummary>,
) -> Element {
    // The remembered device when this scan did not see it: still a visible,
    // selectable Connect target rather than a value in a closed field.
    let unseen_last_used = last_used
        .clone()
        .filter(|id| !devices.iter().any(|device| &device.id == id));
    rsx! {
        div { class: "device-list", role: "group", aria_label: "Nearby devices",
            if let Some(id) = unseen_last_used {
                {
                    let selected = selected_peer.as_deref() == Some(id.as_str());
                    let chosen = id.clone();
                    rsx! {
                        button {
                            class: if selected { "device-row selected" } else { "device-row" },
                            r#type: "button",
                            aria_pressed: selected,
                            disabled,
                            onclick: move |_| onselect_last.call(chosen.clone()),
                            span {
                                strong { "Last used device" }
                                small {
                                    class: "mono",
                                    "{id}"
                                    if selected {
                                        span { class: "selected-tag", " · Selected" }
                                    }
                                }
                            }
                            span { class: "muted", "Not seen in this scan" }
                        }
                    }
                }
            }
            if devices.is_empty() {
                p { class: "muted", "{empty_message}" }
            }
            for device in devices {
                Fragment { key: "{device.id}",
                {
                    let selected = selected_peer.as_deref() == Some(device.id.as_str());
                    let was_last_used = last_used.as_deref() == Some(device.id.as_str());
                    let row_class = if selected {
                        "device-row selected"
                    } else {
                        "device-row"
                    };
                    let signal = device
                        .rssi
                        .map(|rssi| format!("{rssi} dBm"))
                        .unwrap_or_else(|| "Signal unknown".to_string());
                    let selected_device = device.clone();
                    let connect_device = device.clone();
                    rsx! {
                        button {
                            class: row_class,
                            r#type: "button",
                            aria_pressed: selected,
                            disabled,
                            onclick: move |_| onselect.call(selected_device.clone()),
                            ondoubleclick: move |_| onconnect.call(connect_device.clone()),
                            span {
                                strong { "{device.label}" }
                                small {
                                    "{device.detail}"
                                    if was_last_used {
                                        span { class: "current-tag", " · Last used" }
                                    }
                                    if selected {
                                        span { class: "selected-tag", " · Selected" }
                                    }
                                }
                            }
                            span { class: "mono", "{signal}" }
                        }
                    }
                }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_height_tracks_content_with_screen_bounds() {
        assert_eq!(target_window_height(720.0, 1_080.0), 720.0);
        assert_eq!(target_window_height(520.0, 1_080.0), 600.0);
        assert_eq!(target_window_height(1_200.0, 1_080.0), 1_000.0);
    }

    #[test]
    fn only_a_resize_this_app_did_not_ask_for_counts_as_manual() {
        let state = AutoResize::default();

        state.on_resized(600.0);
        state.requested.set(true);
        state.on_resized(720.0);
        assert!(!state.manual.get());

        state.on_resized(721.0);
        assert!(!state.manual.get());

        state.on_resized(900.0);
        assert!(state.manual.get());
    }

    #[test]
    fn scan_status_message_covers_every_state() {
        assert_eq!(
            scan_status_message(&ScanState::Idle, 0),
            "Ready to scan for nearby Netprov devices."
        );
        assert_eq!(
            scan_status_message(&ScanState::Complete, 2),
            "2 devices found"
        );
        assert_eq!(
            scan_status_message(&ScanState::Failed("adapter off".into()), 0),
            "Scan failed: adapter off"
        );
    }

    #[test]
    fn discovery_operations_are_blocked_while_scanning() {
        let lifecycle = ConnectionLifecycle::default();

        assert!(discovery_operation_allowed(&lifecycle, &ScanState::Idle));
        assert!(!discovery_operation_allowed(
            &lifecycle,
            &ScanState::Scanning
        ));
    }

    #[test]
    fn successful_connection_keeps_the_captured_discovered_identity() {
        let device = DeviceSummary {
            id: "opaque-peer-a".into(),
            label: "Workshop device".into(),
            detail: "AA:BB:CC:DD:EE:FF".into(),
            rssi: Some(-42),
        };
        let mut peer_form = device.id.clone();
        let mut selected_form = Some(device);
        let mut lifecycle = ConnectionLifecycle::default();

        lifecycle.begin_connect(capture_connected_device(&peer_form, selected_form.as_ref()));
        lifecycle.connect_succeeded();
        peer_form = "opaque-peer-b".into();
        selected_form = None;

        let connected = lifecycle.target.as_ref().unwrap();
        assert_eq!(connected.peer_id, "opaque-peer-a");
        assert_eq!(connected.label, "Workshop device");
        assert_eq!(connected.detail, "AA:BB:CC:DD:EE:FF · opaque-peer-a");
        assert_eq!(peer_form, "opaque-peer-b");
        assert!(selected_form.is_none());
    }

    #[test]
    fn manual_connection_captures_the_opaque_peer_with_generic_copy() {
        let mut lifecycle = ConnectionLifecycle::default();

        lifecycle.begin_connect(capture_connected_device("opaque-manual-peer", None));
        lifecycle.connect_succeeded();

        let connected = lifecycle.target.as_ref().unwrap();
        assert_eq!(connected.peer_id, "opaque-manual-peer");
        assert_eq!(connected.label, "Netprov device");
        assert_eq!(connected.detail, "opaque-manual-peer");
    }

    #[test]
    fn disconnect_stays_gated_on_error_and_can_be_retried() {
        let mut lifecycle = ConnectionLifecycle::default();
        lifecycle.begin_connect(capture_connected_device("opaque-peer", None));
        lifecycle.connect_succeeded();

        assert!(lifecycle.begin_disconnect());
        assert_eq!(lifecycle.phase, ConnectionPhase::Disconnecting);
        assert!(!lifecycle.discovery_enabled());
        assert!(!lifecycle.finish_disconnect(Err("link still active".into())));
        assert_eq!(lifecycle.phase, ConnectionPhase::Connected);
        assert_eq!(lifecycle.error.as_deref(), Some("link still active"));
        assert!(lifecycle.target.is_some());
        assert!(!lifecycle.discovery_enabled());

        assert!(lifecycle.begin_disconnect());
        assert!(lifecycle.finish_disconnect(Ok(())));
        assert_eq!(lifecycle.phase, ConnectionPhase::Discovery);
        assert!(lifecycle.target.is_none());
        assert!(lifecycle.error.is_none());
        assert!(lifecycle.discovery_enabled());
    }
}
