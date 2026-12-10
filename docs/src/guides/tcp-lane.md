# TCP Lane

Once a device is on the network, BLE is the slowest way to reach it. The TCP
lane carries the same session over the network: the same PSK, the same HMAC
handshake, the same operations and the same lockout as BLE.

## Security

BLE gets encryption from pairing. TCP has none of its own, so the lane first
runs a `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s` handshake keyed from the device
PSK. A peer without the PSK cannot complete it, and everything afterwards,
Wi-Fi passphrases included, is encrypted. A failed handshake counts as a
failed authentication against the connecting IP address.

## Enabling it on a device

The lane is off by default. Turn it on with `--tcp-listen`, and let the
service open network sockets (the packaged unit allows only `AF_UNIX`):

```ini
# /etc/systemd/system/netprovd.service.d/tcp-lane.conf
[Service]
ExecStart=
ExecStart=/usr/bin/netprovd serve-ble --tcp-listen 0.0.0.0:9600
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
```

Then `systemctl daemon-reload && systemctl restart netprovd`.

## Connecting

Build the CLI with the `tcp` feature and point it at the device:

```bash
netprov --endpoint 192.168.1.50:9600 list
```

A wrong key shows as `authentication failed` when connecting. An idle
connection is closed after five minutes.

## Limits

- Changing the network the lane runs over (`wifi-connect`, `set-dhcp`,
  `set-static` on that interface) can drop the connection before the reply
  arrives. Check the result over BLE, or reconnect at the new address.
- There is no discovery: you need the device's address.
- The desktop app uses BLE only.
