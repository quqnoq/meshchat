# Security Policy

MeshChat is **experimental and has not been independently audited**.
Do not rely on it where your safety depends on it.

## Supported versions

Only the latest release on the `main` branch receives fixes.
Phones should run the same version. Older direct-message formats stay
readable, but newer protocol options (such as forward secrecy) only work
between phones that both support them.

## Reporting a vulnerability

Please report privately. Do **not** open a public issue for a
vulnerability that is not yet fixed.

1. Open the **Security** tab of this repository.
2. Choose **Report a vulnerability** (GitHub private reporting).
3. Include the affected version, steps to reproduce, and the impact.

You can expect an acknowledgement, but this is a hobby project:
there is no bug bounty and no guaranteed response time.

## Never commit secrets

Signing keystores (`.jks`, `.keystore`), their passwords, and any
exported identity keys must never be committed. Release signing uses
GitHub Actions secrets. If a secret was ever committed, treat it as
leaked and replace it.

## Known limitations

- Forward secrecy is daily, not per message, and only works between phones
  that both run a version with it and have it switched on. Otherwise messages
  are encrypted to long-term keys, so a later compromise of a recipient's
  long-term keys exposes recorded traffic. Traffic from the last day or so is
  exposed either way. See [docs/security.md](docs/security.md).
- The relay queue can be flooded with junk packets, which can delay
  or drop forwarded messages.
- Group chats use a shared passphrase. Anyone who knows it can read
  the room. The replay cache keeps packet hashes (not text) for 13 hours,
  also across restarts, but clearing the app's data clears it.
- Contact names are self-asserted. Verify key fingerprints (the
  checkmark) before trusting a name.
- Bluetooth metadata is visible to nearby devices: contact names,
  public keys, room names, and padded packet sizes.
- Messages with a clock more than 10 minutes ahead, or older than
  12 hours, are rejected. Messages pasted from another app are accepted for
  40 hours and have no forward secrecy.
