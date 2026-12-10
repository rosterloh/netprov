//! App-facing client SDK for netprov.
//!
//! The SDK keeps UI code away from wire details. BLE is the primary product
//! transport; the encrypted TCP lane carries the same session over the
//! network once a device is on it.

#[cfg(feature = "ble")]
pub mod ble;
#[cfg(feature = "tcp")]
pub mod client;
pub mod ops;

#[cfg(feature = "ble")]
pub use ble::{BleClient, BleDevice, PEER_ID_HINT, PeerId, parse_peer_id};
#[cfg(feature = "tcp")]
pub use client::TcpClient;
pub use ops::{Netprov, ProvisioningClient, SdkError};
