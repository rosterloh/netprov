use crate::operations::{
    DeviceSnapshot, InterfaceSnapshot, IpChange, Ipv4Change, SharedClient, StaticIpv4Form,
    StaticIpv4Invalid, apply_ip_config, awaiting_lease, connect_selected_wifi,
    dedupe_wifi_networks, fetch_snapshot, mutation_failure_message, prepare_ip_change,
    replace_interface_config, scan_wifi, sort_wifi_networks, static_ipv4_invalid_fields,
    wifi_password_too_short,
};
use dioxus::prelude::*;
use netprov_protocol::{IfaceState, IfaceType, IpConfig, Ipv4Method, Security, WifiNetwork};
use std::rc::Rc;
use std::time::Duration;

const TOAST_DURATION: Duration = Duration::from_secs(10);
const LEASE_POLL_INTERVAL: Duration = Duration::from_secs(2);
const LEASE_POLL_ATTEMPTS: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActiveTab {
    Overview,
    Wifi,
    Interfaces,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TabDirection {
    Previous,
    Next,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WifiOperation {
    Idle,
    Scanning,
    Connecting,
}

/// The pending change lives in the state that needs it, so "confirming with
/// nothing to confirm" and "confirming while applying" cannot be expressed.
#[derive(Clone, Debug, PartialEq)]
enum IpOperation {
    Idle,
    Confirming(IpChange),
    Applying,
}

fn adjacent_tab(tab: ActiveTab, direction: TabDirection) -> ActiveTab {
    match (tab, direction) {
        (ActiveTab::Overview, TabDirection::Previous) => ActiveTab::Interfaces,
        (ActiveTab::Overview, TabDirection::Next) => ActiveTab::Wifi,
        (ActiveTab::Wifi, TabDirection::Previous) => ActiveTab::Overview,
        (ActiveTab::Wifi, TabDirection::Next) => ActiveTab::Interfaces,
        (ActiveTab::Interfaces, TabDirection::Previous) => ActiveTab::Wifi,
        (ActiveTab::Interfaces, TabDirection::Next) => ActiveTab::Overview,
    }
}

fn wifi_status_message(
    operation: WifiOperation,
    ssid: Option<&str>,
    count: usize,
    scanned: bool,
) -> String {
    match operation {
        WifiOperation::Scanning => "Scanning for Wi-Fi networks…".into(),
        WifiOperation::Connecting => format!("Connecting to {}…", ssid.unwrap_or("Wi-Fi")),
        WifiOperation::Idle if count == 0 && scanned => {
            "No networks found. Move the device closer to an access point and scan again.".into()
        }
        WifiOperation::Idle if count == 0 => "Scan to find nearby networks.".into(),
        WifiOperation::Idle => format!("{} found", count_of(count, "network", "networks")),
    }
}

/// "No networks", "1 network", "3 networks".
pub(crate) fn count_of(count: usize, one: &str, many: &str) -> String {
    match count {
        0 => format!("No {many}"),
        1 => format!("1 {one}"),
        _ => format!("{count} {many}"),
    }
}

pub(crate) fn focus_mounted(element: Option<Rc<MountedData>>) {
    if let Some(element) = element {
        spawn(async move {
            let _ = element.set_focus(true).await;
        });
    }
}

/// The success toast, shared by the panels that report into it.
#[derive(Clone, Copy, PartialEq)]
struct Toast {
    message: Signal<Option<String>>,
    generation: Signal<u32>,
}

impl Toast {
    fn clear(mut self) {
        // A write notifies readers even when nothing changed.
        if self.message.peek().is_some() {
            self.message.set(None);
        }
    }

    fn show(mut self, text: String) {
        let generation = self.generation.peek().wrapping_add(1);
        self.generation.set(generation);
        self.message.set(Some(text));
        spawn(async move {
            tokio::time::sleep(TOAST_DURATION).await;
            // A newer toast owns the region by now.
            if *self.generation.peek() == generation {
                self.message.set(None);
            }
        });
    }
}

/// What the panels share about the connected device.
#[derive(Clone, Copy, PartialEq)]
struct DeviceState {
    snapshot: Signal<Option<DeviceSnapshot>>,
    updated_at: Signal<Option<String>>,
}

impl DeviceState {
    /// Refetches what a mutation's reply does not carry: a new lease, link state.
    async fn refresh(mut self, client: SharedClient) -> Result<(), String> {
        let next = fetch_snapshot(client).await?;
        // A disconnect may have cleared it while this waited for the client.
        if self.snapshot.peek().is_some() {
            self.snapshot.set(Some(next));
            self.stamp().await;
        }
        Ok(())
    }

    /// The webview formats the time, so it follows the user's locale without
    /// a date dependency.
    async fn stamp(mut self) {
        if let Ok(time) = document::eval("return new Date().toLocaleTimeString();").await
            && let Some(time) = time.as_str()
        {
            self.updated_at.set(Some(time.to_string()));
        }
    }

    /// A DHCP lease can land after the change itself has converged.
    async fn follow_lease(self, client: SharedClient) {
        for _ in 0..LEASE_POLL_ATTEMPTS {
            let waiting = self.snapshot.peek().as_ref().is_some_and(awaiting_lease);
            if !waiting {
                return;
            }
            tokio::time::sleep(LEASE_POLL_INTERVAL).await;
            if self.refresh(client.clone()).await.is_err() {
                return;
            }
        }
    }
}

fn stale_state_message(err: &str) -> String {
    format!("The change was applied, but the device state could not be refreshed: {err}")
}

#[component]
pub(crate) fn Dashboard(
    client: Signal<Option<SharedClient>>,
    snapshot: Signal<Option<DeviceSnapshot>>,
    device_name: String,
    device_detail: String,
    disconnecting: bool,
    connection_error: Option<String>,
    ondisconnect: EventHandler<()>,
) -> Element {
    let mut active_tab = use_signal(|| ActiveTab::Overview);
    // Owned here rather than by the interfaces panel: confirming blocks the
    // whole workspace, not just that panel.
    let ip_operation = use_signal(|| IpOperation::Idle);
    let toast = Toast {
        message: use_signal(|| None),
        generation: use_signal(|| 0),
    };
    let device = DeviceState {
        snapshot,
        updated_at: use_signal(|| None),
    };
    let mut refreshing = use_signal(|| false);
    let mut refresh_error = use_signal(|| None::<String>);
    use_future(move || device.stamp());
    let mut overview_tab_element = use_signal(|| None::<Rc<MountedData>>);
    let mut wifi_tab_element = use_signal(|| None::<Rc<MountedData>>);
    let mut interfaces_tab_element = use_signal(|| None::<Rc<MountedData>>);

    // The parent drops this component when the snapshot goes, but both
    // subscribe to it, so do not rely on the parent rendering first.
    let Some(snapshot_view) = snapshot() else {
        return rsx! {};
    };
    let active_tab_view = active_tab();
    let overview_active = active_tab_view == ActiveTab::Overview;
    let wifi_active = active_tab_view == ActiveTab::Wifi;
    let interfaces_active = active_tab_view == ActiveTab::Interfaces;
    let blocked = matches!(*ip_operation.read(), IpOperation::Confirming(_)) || disconnecting;
    let interfaces_view = snapshot_view.interfaces;
    let current_ssid = snapshot_view.wifi_status.ssid;
    let wifi_ssid = current_ssid
        .clone()
        .unwrap_or_else(|| "Not connected".into());
    let wifi_signal = snapshot_view
        .wifi_status
        .signal
        .map(|signal| format!("{signal}%"))
        .unwrap_or_else(|| "Signal unavailable".into());
    let wifi_security = snapshot_view
        .wifi_status
        .security
        .as_ref()
        .map(|security| security_label(security).to_string())
        .unwrap_or_else(|| "Security unavailable".into());
    let configured_interfaces = interfaces_view
        .iter()
        .filter(|snapshot| !snapshot.config.addresses.is_empty())
        .count();
    let toast_text = (toast.message)().unwrap_or_default();
    let updated_text = (device.updated_at)()
        .map(|time| format!("Updated {time}"))
        .unwrap_or_default();
    let refreshing_view = refreshing();
    let refresh_error_view = refresh_error();
    let wifi_connected = current_ssid.is_some();
    let setup_done = wifi_connected && configured_interfaces > 0;
    let configured_text = match configured_interfaces {
        0 => "No interface has an address yet".to_string(),
        1 => "1 interface has an address".to_string(),
        count => format!("{count} interfaces have an address"),
    };

    let navigate_tabs = move |event: KeyboardEvent| {
        let direction = match event.key() {
            Key::ArrowLeft => TabDirection::Previous,
            Key::ArrowRight => TabDirection::Next,
            _ => return,
        };
        event.prevent_default();
        let next = adjacent_tab(active_tab(), direction);
        active_tab.set(next);
        focus_mounted(match next {
            ActiveTab::Overview => overview_tab_element.cloned(),
            ActiveTab::Wifi => wifi_tab_element.cloned(),
            ActiveTab::Interfaces => interfaces_tab_element.cloned(),
        });
    };

    let refresh = move |_| {
        if refreshing() {
            return;
        }
        let Some(client) = client() else {
            return;
        };
        refreshing.set(true);
        refresh_error.set(None);
        spawn(async move {
            if let Err(err) = device.refresh(client).await {
                refresh_error.set(Some(format!(
                    "The device state could not be refreshed: {err}"
                )));
            }
            refreshing.set(false);
        });
    };

    rsx! {
        section { id: "workspace-view",
        // `inert` is not in the interpreter's boolean-attribute list, so a
        // `false` would still be written as `inert="false"`, which makes the
        // element inert. Omit the attribute instead.
        div { inert: if blocked { "true" },
        header { class: "device-header",
            div {
                p { class: "eyebrow", "Connected device" }
                h1 { "{device_name}" }
                p { class: "mono muted", "{device_detail}" }
            }
            div { class: "device-actions",
                span { class: if disconnecting { "status" } else { "status success" },
                    if disconnecting { "Disconnecting…" } else { "Secure connection" }
                }
                span { class: "muted updated", "{updated_text}" }
                button {
                    class: "secondary",
                    r#type: "button",
                    disabled: refreshing_view || disconnecting,
                    onclick: refresh,
                    if refreshing_view { "Refreshing…" } else { "Refresh" }
                }
                button {
                    class: "secondary",
                    r#type: "button",
                    disabled: disconnecting,
                    onclick: move |_| ondisconnect.call(()),
                    "Disconnect"
                }
            }
        }

        if let Some(message) = refresh_error_view {
            div {
                class: "message error",
                role: "alert",
                "{message}"
            }
        }

        if let Some(message) = connection_error {
            div {
                class: "message error",
                role: "alert",
                "Disconnect failed: {message}"
            }
        }

        nav {
            class: "tabs",
            role: "tablist",
            aria_label: "Device configuration",
            button {
                id: "overview-tab",
                r#type: "button",
                role: "tab",
                aria_controls: "overview-panel",
                aria_selected: overview_active,
                "tabindex": if overview_active { "0" } else { "-1" },
                onmounted: move |event| overview_tab_element.set(Some(event.data())),
                onkeydown: navigate_tabs,
                onclick: move |_| active_tab.set(ActiveTab::Overview),
                "Overview"
            }
            button {
                id: "wifi-tab",
                r#type: "button",
                role: "tab",
                aria_controls: "wifi-panel",
                aria_selected: wifi_active,
                "tabindex": if wifi_active { "0" } else { "-1" },
                onmounted: move |event| wifi_tab_element.set(Some(event.data())),
                onkeydown: navigate_tabs,
                onclick: move |_| active_tab.set(ActiveTab::Wifi),
                "Wi-Fi"
            }
            button {
                id: "interfaces-tab",
                r#type: "button",
                role: "tab",
                aria_controls: "interfaces-panel",
                aria_selected: interfaces_active,
                "tabindex": if interfaces_active { "0" } else { "-1" },
                onmounted: move |event| interfaces_tab_element.set(Some(event.data())),
                onkeydown: navigate_tabs,
                onclick: move |_| active_tab.set(ActiveTab::Interfaces),
                "Interfaces"
            }
        }

        section {
            id: "overview-panel",
            role: "tabpanel",
            aria_labelledby: "overview-tab",
            hidden: !overview_active,
            div { class: "workspace-grid",
                div { class: "panel",
                    p { class: "eyebrow", "Current state" }
                    h2 { "Network overview" }
                    div { class: "summary-row",
                        div {
                            h3 { "Wi-Fi" }
                            p { class: "muted", "Active wireless connection" }
                        }
                        div { class: "summary-value",
                            strong { "{wifi_ssid}" }
                            small { "{wifi_security} · {wifi_signal}" }
                        }
                    }
                    for interface_snapshot in &interfaces_view {
                        {
                            let mac = interface_snapshot
                                .interface
                                .mac
                                .as_deref()
                                .unwrap_or("MAC unavailable");
                            let address_text = interface_snapshot
                                .config
                                .addresses
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(", ");
                            let address_text = if address_text.is_empty() {
                                "No IPv4 address".to_string()
                            } else {
                                address_text
                            };
                            let method = ipv4_method_label(&interface_snapshot.config.method);
                            let state = iface_state_label(&interface_snapshot.interface.state);
                            rsx! {
                                div { class: "summary-row",
                                    div {
                                        h3 { "{interface_snapshot.interface.name}" }
                                        p { class: "muted mono", "{mac}" }
                                    }
                                    div { class: "summary-value mono",
                                        strong { "{address_text}" }
                                        small {
                                            "{method} · {state}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                aside { class: "panel",
                    p { class: "eyebrow", "Setup progress" }
                    h2 { if setup_done { "Setup complete" } else { "Ready to configure" } }
                    ul { class: "checklist",
                        li {
                            span { class: "checkmark", aria_hidden: "true", "✓" }
                            span {
                                strong { "Securely connected" }
                                small {
                                    class: "muted",
                                    "Authenticated with the device PSK"
                                }
                            }
                        }
                        li {
                            span {
                                class: if current_ssid.is_some() {
                                    "checkmark"
                                } else {
                                    "checkmark pending"
                                },
                                aria_hidden: "true",
                                if current_ssid.is_some() { "✓" } else { "–" }
                            }
                            span {
                                strong {
                                    if current_ssid.is_some() {
                                        "Wi-Fi detected"
                                    } else {
                                        "Wi-Fi not connected"
                                    }
                                }
                                small { class: "muted", "{wifi_ssid}" }
                            }
                        }
                        li {
                            span {
                                class: if configured_interfaces > 0 {
                                    "checkmark"
                                } else {
                                    "checkmark pending"
                                },
                                aria_hidden: "true",
                                if configured_interfaces > 0 { "✓" } else { "–" }
                            }
                            span {
                                strong { "IPv4 configuration" }
                                small {
                                    class: "muted",
                                    "{configured_text}"
                                }
                            }
                        }
                    }
                    button {
                        class: if setup_done { "secondary" } else { "primary" },
                        r#type: "button",
                        onclick: move |_| {
                            if wifi_connected {
                                active_tab.set(ActiveTab::Interfaces);
                                focus_mounted(interfaces_tab_element.cloned());
                            } else {
                                active_tab.set(ActiveTab::Wifi);
                                focus_mounted(wifi_tab_element.cloned());
                            }
                        },
                        if wifi_connected { "Configure interfaces" } else { "Set up Wi-Fi" }
                    }
                }
            }
        }

        WifiPanel {
            client,
            device,
            toast,
            active: wifi_active,
            current_ssid: current_ssid.clone(),
        }
        }

        InterfacesPanel {
            client,
            device,
            toast,
            ip_operation,
            active: interfaces_active,
            blocked,
            interfaces: interfaces_view,
        }

        div { class: if toast_text.is_empty() { "toast toast-empty" } else { "toast" },
            // One persistent live region whose text changes, as in `ScanStatus`.
            span { role: "status", aria_live: "polite", "{toast_text}" }
            if !toast_text.is_empty() {
                button {
                    class: "quiet",
                    r#type: "button",
                    onclick: move |_| toast.clear(),
                    "Dismiss"
                }
            }
        }
        }
    }
}

#[component]
fn WifiPanel(
    client: Signal<Option<SharedClient>>,
    device: DeviceState,
    toast: Toast,
    active: ReadSignal<bool>,
    current_ssid: Option<String>,
) -> Element {
    let mut wifi_networks = use_signal(Vec::<WifiNetwork>::new);
    let mut selected_bssid = use_signal(|| None::<String>);
    let mut wifi_password = use_signal(String::new);
    let mut wifi_operation = use_signal(|| WifiOperation::Idle);
    let mut wifi_error = use_signal(|| None::<String>);
    let mut password_too_short = use_signal(|| false);
    let mut show_password = use_signal(|| false);
    let mut scanned = use_signal(|| false);
    let mut auto_scan_started = use_signal(|| false);
    let mut password_element = use_signal(|| None::<Rc<MountedData>>);
    let mut snapshot = device.snapshot;

    let wifi_networks_view = wifi_networks();
    let selected_bssid_view = selected_bssid();
    let wifi_password_view = wifi_password();
    let wifi_error_view = wifi_error();
    let wifi_password_invalid = password_too_short();
    let show_password_view = show_password();
    let scanned_view = scanned();
    let wifi_operation_view = wifi_operation();
    let wifi_is_busy = wifi_operation_view != WifiOperation::Idle;
    let wifi_is_scanning = wifi_operation_view == WifiOperation::Scanning;
    let wifi_is_connecting = wifi_operation_view == WifiOperation::Connecting;
    let selected_network_view = selected_bssid_view
        .as_deref()
        .and_then(|bssid| {
            wifi_networks_view
                .iter()
                .find(|network| network.bssid == bssid)
        })
        .cloned();
    let wifi_form_title = selected_network_view
        .as_ref()
        .map(|network| network.ssid.clone())
        .unwrap_or_else(|| "Select a network".into());
    let wifi_form_copy = selected_network_view
        .as_ref()
        .map(|network| {
            let security = network
                .security
                .as_ref()
                .map(|security| security_label(security).to_string())
                .unwrap_or_else(|| "Unknown security".into());
            let signal = network
                .signal
                .map(|signal| format!("{signal}%"))
                .unwrap_or_else(|| "unknown".into());
            format!("{security} network · {signal} signal")
        })
        .unwrap_or_else(|| "Choose a network to enter its credentials.".into());
    let needs_wifi_password = selected_network_view
        .as_ref()
        .is_some_and(|network| !matches!(network.security.as_ref(), Some(&Security::Open)));
    let wifi_status_text = wifi_status_message(
        wifi_operation_view,
        selected_network_view
            .as_ref()
            .map(|network| network.ssid.as_str()),
        wifi_networks_view.len(),
        scanned_view,
    );

    let start_scan = use_callback(move |()| {
        // `disabled` only lands with the next render; a queued click can beat
        // it. Peeks, so the effect below does not subscribe to what this writes.
        if *wifi_operation.peek() != WifiOperation::Idle {
            return;
        }
        let Some(client) = client.peek().clone() else {
            return;
        };
        wifi_operation.set(WifiOperation::Scanning);
        wifi_error.set(None);
        password_too_short.set(false);
        toast.clear();
        spawn(async move {
            match scan_wifi(client).await {
                Ok(mut networks) => {
                    sort_wifi_networks(&mut networks);
                    dedupe_wifi_networks(&mut networks);
                    wifi_networks.set(networks);
                    selected_bssid.set(None);
                    scanned.set(true);
                }
                Err(err) => wifi_error.set(Some(err)),
            }
            wifi_operation.set(WifiOperation::Idle);
        });
    });

    // Scan the first time the tab is opened, as the device list does on launch.
    use_effect(move || {
        if active() && !*auto_scan_started.peek() {
            auto_scan_started.set(true);
            start_scan.call(());
        }
    });

    let connect_wifi = move |event: FormEvent| {
        event.prevent_default();
        if wifi_operation() != WifiOperation::Idle {
            return;
        }
        let Some(client) = client() else {
            return;
        };
        let Some(bssid) = selected_bssid() else {
            wifi_error.set(Some("Select a Wi-Fi network.".into()));
            return;
        };
        let Some(network) = wifi_networks()
            .into_iter()
            .find(|network| network.bssid == bssid)
        else {
            wifi_error.set(Some(
                "The selected Wi-Fi network is no longer available.".into(),
            ));
            return;
        };
        let ssid = network.ssid.clone();
        let password = wifi_password();
        password_too_short.set(wifi_password_too_short(
            network.security.as_ref(),
            &password,
        ));
        wifi_operation.set(WifiOperation::Connecting);
        wifi_error.set(None);
        toast.clear();
        spawn(async move {
            match connect_selected_wifi(client.clone(), network, password).await {
                Ok(status) => {
                    snapshot.with_mut(|snapshot| {
                        if let Some(snapshot) = snapshot {
                            snapshot.wifi_status = status;
                        }
                    });
                    if let Err(err) = device.refresh(client.clone()).await {
                        wifi_error.set(Some(stale_state_message(&err)));
                    }
                    wifi_password.set(String::new());
                    show_password.set(false);
                    toast.show(format!("Connected to {ssid}"));
                }
                Err(err) => wifi_error.set(Some(mutation_failure_message("Wi-Fi connection", err))),
            }
            wifi_operation.set(WifiOperation::Idle);
            device.follow_lease(client).await;
        });
    };

    rsx! {
        section {
            id: "wifi-panel",
            role: "tabpanel",
            aria_labelledby: "wifi-tab",
            hidden: !active(),
            div { class: "network-layout",
                div { class: "panel",
                    div { class: "panel-heading",
                        div {
                            p { class: "eyebrow", "Nearby networks" }
                            h2 { "Choose Wi-Fi" }
                        }
                        button {
                            class: "secondary",
                            r#type: "button",
                            disabled: wifi_is_busy,
                            onclick: move |_| start_scan.call(()),
                            if wifi_is_scanning {
                                "Scanning…"
                            } else if scanned_view {
                                "Scan again"
                            } else {
                                "Scan"
                            }
                        }
                    }
                    p { class: "muted", role: "status",
                        "{wifi_status_text}"
                    }
                    div {
                        class: "network-list",
                        role: "group",
                        aria_label: "Nearby Wi-Fi networks",
                        for network in wifi_networks_view {
                            Fragment { key: "{network.bssid}",
                            {
                                let selected = selected_bssid_view.as_deref()
                                    == Some(network.bssid.as_str());
                                let current = current_ssid.as_deref()
                                    == Some(network.ssid.as_str());
                                let row_class = if selected {
                                    "network-row selected"
                                } else {
                                    "network-row"
                                };
                                let signal = network
                                    .signal
                                    .map(|signal| format!("{signal}%"))
                                    .unwrap_or_else(|| "-".to_string());
                                let security = network
                                    .security
                                    .as_ref()
                                    .map(|security| security_label(security).to_string())
                                    .unwrap_or_else(|| "Unknown".to_string());
                                let selected_network = network.clone();
                                rsx! {
                                    button {
                                        class: row_class,
                                        r#type: "button",
                                        aria_pressed: selected,
                                        disabled: wifi_is_busy,
                                        onclick: move |_| {
                                            selected_bssid.set(Some(
                                                selected_network.bssid.clone()
                                            ));
                                            wifi_error.set(None);
                                            password_too_short.set(false);
                                            focus_mounted(password_element.cloned());
                                        },
                                        span {
                                            strong { "{network.ssid}" }
                                            small {
                                                "{security}"
                                                if current {
                                                    span {
                                                        class: "current-tag",
                                                        " · Connected"
                                                    }
                                                }
                                                if selected {
                                                    span {
                                                        class: "selected-tag",
                                                        " · Selected"
                                                    }
                                                }
                                            }
                                        }
                                        span { class: "mono signal", "{signal}" }
                                    }
                                }
                            }
                            }
                        }
                    }
                }
                form { class: "panel", onsubmit: connect_wifi,
                    p { class: "eyebrow", "Connection" }
                    h2 { "{wifi_form_title}" }
                    p { class: "muted", "{wifi_form_copy}" }
                    div { class: "form-stack",
                        if needs_wifi_password {
                            div { class: "field",
                                label { r#for: "wifi-password", "Wi-Fi password" }
                                div { class: "input-action",
                                    input {
                                        id: "wifi-password",
                                        r#type: if show_password_view { "text" } else { "password" },
                                        autocomplete: "new-password",
                                        minlength: 8,
                                        value: "{wifi_password_view}",
                                        aria_invalid: wifi_password_invalid,
                                        aria_describedby: if wifi_password_invalid { "wifi-error" },
                                        disabled: wifi_is_busy,
                                        onmounted: move |event| {
                                            let element = event.data();
                                            password_element.set(Some(element.clone()));
                                            focus_mounted(Some(element));
                                        },
                                        oninput: move |event| wifi_password.set(event.value()),
                                    }
                                    button {
                                        class: "secondary",
                                        r#type: "button",
                                        aria_label: if show_password_view { "Hide password" } else { "Show password" },
                                        disabled: wifi_is_busy,
                                        onclick: move |_| show_password.toggle(),
                                        if show_password_view { "Hide" } else { "Show" }
                                    }
                                }
                            }
                        }
                        if let Some(message) = wifi_error_view {
                            div {
                                id: "wifi-error",
                                class: "message error",
                                role: "alert",
                                "{message}"
                            }
                        }
                        div { class: "form-actions",
                            button {
                                class: "primary",
                                r#type: "submit",
                                disabled: wifi_is_busy || selected_bssid_view.is_none(),
                                if wifi_is_connecting {
                                    "Connecting to {wifi_form_title}…"
                                } else {
                                    "Connect"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn InterfacesPanel(
    client: Signal<Option<SharedClient>>,
    device: DeviceState,
    toast: Toast,
    mut ip_operation: Signal<IpOperation>,
    active: bool,
    blocked: bool,
    interfaces: Vec<InterfaceSnapshot>,
) -> Element {
    let mut selected_interface = use_signal(|| None::<String>);
    let mut dhcp_mode = use_signal(|| true);
    let mut address = use_signal(String::new);
    let mut gateway = use_signal(String::new);
    let mut dns = use_signal(String::new);
    let mut ip_error = use_signal(|| None::<String>);
    let mut ip_invalid = use_signal(StaticIpv4Invalid::default);
    let mut restore_ip_focus = use_signal(|| false);
    let mut apply_ip_button_element = use_signal(|| None::<Rc<MountedData>>);
    let mut cancel_ip_button_element = use_signal(|| None::<Rc<MountedData>>);
    let mut confirm_ip_button_element = use_signal(|| None::<Rc<MountedData>>);
    let mut snapshot = device.snapshot;

    use_effect(move || {
        if restore_ip_focus() && *ip_operation.read() == IpOperation::Idle {
            restore_ip_focus.set(false);
            focus_mounted(apply_ip_button_element.cloned());
        }
    });

    let interfaces_view = interfaces;
    let selected_interface_view = selected_interface();
    let dhcp_mode_view = dhcp_mode();
    let address_view = address();
    let gateway_view = gateway();
    let dns_view = dns();
    let ip_error_view = ip_error();
    let ip_invalid_view = ip_invalid();
    let pending = match &*ip_operation.read() {
        IpOperation::Confirming(change) => Some(change.clone()),
        _ => None,
    }
    .map(|change| {
        let current = interfaces_view
            .iter()
            .find(|snapshot| snapshot.interface.name == change.iface)
            .map_or_else(
                || "Unknown".to_string(),
                |snapshot| config_summary(&snapshot.config),
            );
        (change.iface, current, describe_ipv4_change(&change.config))
    });
    let ip_is_busy = *ip_operation.read() == IpOperation::Applying;
    let selected_interface_snapshot = selected_interface_view
        .as_deref()
        .and_then(|name| {
            interfaces_view
                .iter()
                .find(|snapshot| snapshot.interface.name == name)
        })
        .cloned();
    let selected_interface_title = selected_interface_snapshot
        .as_ref()
        .map(|snapshot| snapshot.interface.name.clone())
        .unwrap_or_else(|| "Select an interface".into());
    let selected_interface_detail = selected_interface_snapshot
        .as_ref()
        .map(|snapshot| {
            format!(
                "{} · {}",
                iface_type_label(&snapshot.interface.iface_type),
                snapshot
                    .interface
                    .mac
                    .as_deref()
                    .unwrap_or("MAC unavailable")
            )
        })
        .unwrap_or_else(|| "Choose an interface to edit its IPv4 configuration.".into());
    let selected_interface_summary = selected_interface_snapshot
        .as_ref()
        .map(|snapshot| config_summary(&snapshot.config))
        .unwrap_or_else(|| {
            format!(
                "{} available",
                count_of(interfaces_view.len(), "interface", "interfaces")
            )
        });

    let request_ip_change = move |event: FormEvent| {
        event.prevent_default();
        if *ip_operation.read() != IpOperation::Idle {
            return;
        }
        let (address, gateway, dns) = (address(), gateway(), dns());
        let form = StaticIpv4Form {
            address: &address,
            gateway: &gateway,
            dns: &dns,
        };
        let invalid = if dhcp_mode() {
            StaticIpv4Invalid::default()
        } else {
            static_ipv4_invalid_fields(form)
        };
        ip_invalid.set(invalid);
        match prepare_ip_change(selected_interface(), dhcp_mode(), form) {
            Ok(change) => {
                ip_error.set(None);
                ip_operation.set(IpOperation::Confirming(change));
            }
            Err(err) => ip_error.set(Some(err)),
        }
    };

    let mut close_ip_confirmation = move || {
        let confirming = matches!(*ip_operation.peek(), IpOperation::Confirming(_));
        if confirming {
            ip_operation.set(IpOperation::Idle);
            restore_ip_focus.set(true);
        }
    };

    let apply_ip = move |_| {
        let Some(client) = client() else {
            return;
        };
        // `disabled` only lands with the next render; a queued second click
        // finds `Applying` here and stops.
        let IpOperation::Confirming(change) = ip_operation() else {
            return;
        };
        ip_operation.set(IpOperation::Applying);
        ip_error.set(None);
        toast.clear();
        spawn(async move {
            let iface = change.iface.clone();
            match apply_ip_config(client.clone(), change).await {
                Ok(config) => {
                    snapshot.with_mut(|snapshot| {
                        if let Some(snapshot) = snapshot {
                            replace_interface_config(snapshot, &iface, config);
                        }
                    });
                    if let Err(err) = device.refresh(client.clone()).await {
                        ip_error.set(Some(stale_state_message(&err)));
                    }
                    toast.show("Network configuration updated".into());
                }
                Err(err) => {
                    ip_error.set(Some(mutation_failure_message("Network configuration", err)))
                }
            }
            ip_operation.set(IpOperation::Idle);
            restore_ip_focus.set(true);
            device.follow_lease(client).await;
        });
    };

    rsx! {
        section {
            id: "interfaces-panel",
            role: "tabpanel",
            aria_labelledby: "interfaces-tab",
            hidden: !active,
            // Outside the workspace wrapper so the dialog below is not inert too.
            inert: if blocked { "true" },
            div { class: "interface-layout",
                div { class: "panel",
                    p { class: "eyebrow", "Network hardware" }
                    h2 { "Interfaces" }
                    p { class: "muted mono", "{selected_interface_summary}" }
                    div {
                        class: "interface-list",
                        role: "group",
                        aria_label: "Network interfaces",
                        for interface_snapshot in interfaces_view {
                            Fragment { key: "{interface_snapshot.interface.name}",
                            {
                                let selected = selected_interface_view.as_deref()
                                    == Some(interface_snapshot.interface.name.as_str());
                                let row_class = if selected {
                                    "interface-row selected"
                                } else {
                                    "interface-row"
                                };
                                let iface = interface_snapshot.interface.clone();
                                let iface_kind = iface_type_label(&iface.iface_type);
                                let iface_state = iface_state_label(&iface.state);
                                let address_text = interface_snapshot
                                    .config
                                    .addresses
                                    .first()
                                    .map(ToString::to_string)
                                    .unwrap_or_else(|| "No address".into());
                                let selected_snapshot = interface_snapshot;
                                rsx! {
                                    button {
                                        class: row_class,
                                        r#type: "button",
                                        aria_pressed: selected,
                                        disabled: ip_is_busy,
                                        onclick: move |_| {
                                            let config = &selected_snapshot.config;
                                            selected_interface.set(Some(
                                                selected_snapshot.interface.name.clone()
                                            ));
                                            dhcp_mode.set(matches!(
                                                config.method,
                                                Ipv4Method::Auto
                                            ));
                                            address.set(
                                                config
                                                    .addresses
                                                    .first()
                                                    .map(ToString::to_string)
                                                    .unwrap_or_default()
                                            );
                                            gateway.set(
                                                config
                                                    .gateway
                                                    .map(|value| value.to_string())
                                                    .unwrap_or_default()
                                            );
                                            dns.set(
                                                config
                                                    .dns
                                                    .iter()
                                                    .map(ToString::to_string)
                                                    .collect::<Vec<_>>()
                                                    .join(", ")
                                            );
                                            ip_error.set(None);
                                            ip_invalid.set(StaticIpv4Invalid::default());
                                        },
                                        span {
                                            strong { "{iface.name}" }
                                            small {
                                                "{iface_kind} · {iface_state}"
                                                if selected {
                                                    span {
                                                        class: "selected-tag",
                                                        " · Selected"
                                                    }
                                                }
                                            }
                                        }
                                        span { class: "mono", "{address_text}" }
                                    }
                                }
                            }
                            }
                        }
                    }
                }
                form { class: "panel", onsubmit: request_ip_change,
                    p { class: "eyebrow", "IPv4 configuration" }
                    h2 { "{selected_interface_title}" }
                    p { class: "muted mono", "{selected_interface_detail}" }
                    div { class: "form-stack",
                        fieldset {
                            disabled: selected_interface_view.is_none() || ip_is_busy,
                            legend { "Address assignment" }
                            div { class: "segmented",
                                label {
                                    input {
                                        r#type: "radio",
                                        name: "ipv4-mode",
                                        value: "DHCP",
                                        checked: dhcp_mode_view,
                                        onchange: move |_| dhcp_mode.set(true),
                                    }
                                    span { "DHCP" }
                                }
                                label {
                                    input {
                                        r#type: "radio",
                                        name: "ipv4-mode",
                                        value: "Static",
                                        checked: !dhcp_mode_view,
                                        onchange: move |_| dhcp_mode.set(false),
                                    }
                                    span { "Static" }
                                }
                            }
                        }
                        if !dhcp_mode_view {
                            div { class: "form-stack",
                                label {
                                    span { "IP address and prefix length" }
                                    input {
                                        class: "mono",
                                        inputmode: "decimal",
                                        placeholder: "192.168.1.20/24",
                                        aria_required: "true",
                                        aria_describedby: if ip_invalid_view.address { "ip-error" },
                                        value: "{address_view}",
                                        aria_invalid: ip_invalid_view.address,
                                        disabled: ip_is_busy,
                                        oninput: move |event| address.set(event.value()),
                                    }
                                }
                                label {
                                    span { "Gateway (optional)" }
                                    input {
                                        class: "mono",
                                        inputmode: "decimal",
                                        placeholder: "192.168.1.1",
                                        aria_describedby: if ip_invalid_view.gateway { "ip-error" },
                                        value: "{gateway_view}",
                                        aria_invalid: ip_invalid_view.gateway,
                                        disabled: ip_is_busy,
                                        oninput: move |event| gateway.set(event.value()),
                                    }
                                }
                                label {
                                    span { "DNS servers" }
                                    input {
                                        class: "mono",
                                        inputmode: "decimal",
                                        placeholder: "1.1.1.1, 8.8.8.8",
                                        aria_required: "true",
                                        value: "{dns_view}",
                                        aria_describedby: if ip_invalid_view.dns { "dns-hint ip-error" } else { "dns-hint" },
                                        aria_invalid: ip_invalid_view.dns,
                                        disabled: ip_is_busy,
                                        oninput: move |event| dns.set(event.value()),
                                    }
                                    small {
                                        id: "dns-hint",
                                        class: "muted",
                                        "Separate multiple addresses with commas."
                                    }
                                }
                            }
                        }
                        if let Some(message) = ip_error_view {
                            div {
                                id: "ip-error",
                                class: "message error",
                                role: "alert",
                                "{message}"
                            }
                        }
                        div { class: "form-actions",
                            button {
                                class: "primary",
                                r#type: "submit",
                                disabled: selected_interface_view.is_none() || ip_is_busy,
                                onmounted: move |event| {
                                    apply_ip_button_element.set(Some(event.data()))
                                },
                                if ip_is_busy {
                                    "Applying…"
                                } else {
                                    "Apply configuration"
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some((pending_iface, pending_current, pending_next)) = pending {
            div { class: "dialog-overlay",
                dialog {
                    id: "ip-confirm-dialog",
                    open: true,
                    aria_labelledby: "ip-confirm-title",
                    aria_modal: "true",
                    onkeydown: move |event: KeyboardEvent| {
                        if event.key() == Key::Escape {
                            event.prevent_default();
                            close_ip_confirmation();
                        }
                    },
                    div { class: "dialog-body",
                        h2 { id: "ip-confirm-title", "Change IPv4 on {pending_iface}?" }
                        dl { class: "change-summary",
                            dt { "Now" }
                            dd { class: "mono", "{pending_current}" }
                            dt { "After" }
                            dd { class: "mono", "{pending_next}" }
                        }
                        p {
                            class: "muted",
                            "The device may drop off this network for a moment. Your Bluetooth connection to it stays up, so you can change the settings back from here."
                        }
                        div { class: "dialog-actions",
                            button {
                                class: "secondary",
                                r#type: "button",
                                // `autofocus` only fires for the first one in a
                                // document's lifetime, so a reopened dialog
                                // would leave focus behind the inert workspace.
                                onmounted: move |event| {
                                    let element = event.data();
                                    cancel_ip_button_element.set(Some(element.clone()));
                                    focus_mounted(Some(element));
                                },
                                onkeydown: move |event: KeyboardEvent| {
                                    if event.key() == Key::Tab {
                                        event.prevent_default();
                                        focus_mounted(confirm_ip_button_element.cloned());
                                    }
                                },
                                onclick: move |_| close_ip_confirmation(),
                                "Cancel"
                            }
                            button {
                                class: "primary caution",
                                r#type: "button",
                                onmounted: move |event| {
                                    confirm_ip_button_element.set(Some(event.data()))
                                },
                                onkeydown: move |event: KeyboardEvent| {
                                    if event.key() == Key::Tab {
                                        event.prevent_default();
                                        focus_mounted(cancel_ip_button_element.cloned());
                                    }
                                },
                                onclick: apply_ip,
                                "Apply to {pending_iface}"
                            }
                        }
                    }
                }
            }
        }
    }
}

/// "DHCP · 192.168.1.37/24", for an interface's current configuration.
fn config_summary(config: &IpConfig) -> String {
    let address = config
        .addresses
        .first()
        .map_or_else(|| "No address".to_string(), ToString::to_string);
    format!("{} · {address}", ipv4_method_label(&config.method))
}

/// What the confirmation dialog shows for the configuration about to apply.
fn describe_ipv4_change(change: &Ipv4Change) -> String {
    match change {
        Ipv4Change::Dhcp => "DHCP · address assigned by the network".into(),
        Ipv4Change::Static(config) => {
            let gateway = config.gateway.map_or_else(
                || "no gateway".to_string(),
                |gateway| format!("gateway {gateway}"),
            );
            let dns = config
                .dns
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("Static · {} · {gateway} · DNS {dns}", config.address)
        }
    }
}

fn security_label(security: &Security) -> &'static str {
    match security {
        Security::Open => "Open",
        Security::Wep => "WEP",
        Security::WpaPsk => "WPA",
        Security::Wpa2Psk => "WPA2",
        Security::Wpa3 => "WPA3",
    }
}

fn iface_type_label(iface_type: &IfaceType) -> &'static str {
    match iface_type {
        IfaceType::Ethernet => "Ethernet",
        IfaceType::Wifi => "Wi-Fi",
        IfaceType::Loopback => "Loopback",
        IfaceType::Other => "Other",
    }
}

fn iface_state_label(state: &IfaceState) -> &'static str {
    match state {
        IfaceState::Up => "Up",
        IfaceState::Down => "Down",
        IfaceState::Unknown => "Unknown",
    }
}

fn ipv4_method_label(method: &Ipv4Method) -> &'static str {
    match method {
        Ipv4Method::Auto => "DHCP",
        Ipv4Method::Manual => "Static",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tab_navigation_wraps_in_both_directions() {
        assert_eq!(
            adjacent_tab(ActiveTab::Overview, TabDirection::Previous),
            ActiveTab::Interfaces
        );
        assert_eq!(
            adjacent_tab(ActiveTab::Interfaces, TabDirection::Next),
            ActiveTab::Overview
        );
    }

    /// The `inert` value the workspace wrapper is created with, as written to
    /// the webview.
    fn rendered_inert(disconnecting: bool) -> Vec<dioxus::dioxus_core::AttributeValue> {
        use dioxus::dioxus_core::Mutation;
        use netprov_protocol::WifiStatus;

        #[component]
        fn Root(disconnecting: bool) -> Element {
            let client = use_signal(|| None::<SharedClient>);
            let snapshot = use_signal(|| {
                Some(DeviceSnapshot {
                    interfaces: Vec::new(),
                    wifi_status: WifiStatus {
                        ssid: None,
                        signal: None,
                        security: None,
                    },
                })
            });
            rsx! {
                Dashboard {
                    client,
                    snapshot,
                    device_name: "device",
                    device_detail: "peer",
                    disconnecting,
                    connection_error: None,
                    ondisconnect: |_| {},
                }
            }
        }

        VirtualDom::new_with_props(Root, RootProps { disconnecting })
            .rebuild_to_vec()
            .edits
            .into_iter()
            .filter_map(|edit| match edit {
                Mutation::SetAttribute {
                    name: "inert",
                    value,
                    ..
                } => Some(value),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn workspace_is_only_inert_while_blocked() {
        use dioxus::dioxus_core::AttributeValue;

        // Any value, even "false", makes a boolean attribute true in the DOM.
        assert!(
            rendered_inert(false)
                .iter()
                .all(|value| *value == AttributeValue::None)
        );
        assert!(
            rendered_inert(true)
                .iter()
                .any(|value| *value != AttributeValue::None)
        );
    }

    #[test]
    fn idle_wifi_status_tells_an_empty_scan_from_no_scan() {
        let idle = |count, scanned| wifi_status_message(WifiOperation::Idle, None, count, scanned);

        assert_eq!(idle(0, false), "Scan to find nearby networks.");
        assert!(idle(0, true).starts_with("No networks found."));
        assert_eq!(idle(1, true), "1 network found");
        assert_eq!(idle(3, true), "3 networks found");
    }

    #[test]
    fn confirmation_names_every_value_of_a_static_change() {
        use netprov_protocol::StaticIpv4;

        let change = Ipv4Change::Static(StaticIpv4 {
            address: "192.168.1.20/24".parse().unwrap(),
            gateway: Some("192.168.1.1".parse().unwrap()),
            dns: vec!["1.1.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()],
        });

        assert_eq!(
            describe_ipv4_change(&change),
            "Static · 192.168.1.20/24 · gateway 192.168.1.1 · DNS 1.1.1.1, 8.8.8.8"
        );
        assert_eq!(
            describe_ipv4_change(&Ipv4Change::Dhcp),
            "DHCP · address assigned by the network"
        );
    }

    #[test]
    fn wifi_operation_status_names_the_active_operation() {
        assert_eq!(
            wifi_status_message(WifiOperation::Scanning, None, 0, false),
            "Scanning for Wi-Fi networks…"
        );
        assert_eq!(
            wifi_status_message(WifiOperation::Connecting, Some("Workshop"), 3, true),
            "Connecting to Workshop…"
        );
    }
}
