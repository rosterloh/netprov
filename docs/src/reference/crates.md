# Workspace Crates

| Crate | Role |
|---|---|
| `netprov-protocol` | Transport-independent CBOR messages, framing, HMAC authentication helpers, and the Noise-encrypted TCP stream. |
| `netprov-server` | The `netprovd` daemon, BLE GATT driver, session state machine, and mock or NetworkManager facade. |
| `netprov-sdk` | The transport-independent provisioning client and BLE/TCP implementations shared by the CLI and desktop app. |
| `netprov-client` | The `netprov` CLI, with the BLE transport and the feature-gated (`tcp`) TCP lane. |
| `netprov-app` | The feature-gated Dioxus desktop UI. |
