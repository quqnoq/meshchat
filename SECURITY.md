# Security Policy

MeshChat is **experimental and has not been independently audited**.
Do not rely on it where your safety depends on it.

## Supported versions

Only the latest release on the `main` branch receives fixes.
All phones in a chat must run the same version; the wire format
changes between versions.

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

- No forward secrecy against later compromise of a recipient's
  long-term keys.
- The relay queue can be flooded with junk packets, which can delay
  or drop forwarded messages.
- Group chats use a shared passphrase. Anyone who knows it can read
  the room. The replay cache is in memory and is lost on restart.
- Contact names are self-asserted. Verify key fingerprints (the
  checkmark) before trusting a name.
- Bluetooth metadata is visible to nearby devices: contact names,
  public keys, room names, and padded packet sizes.
- Messages with a clock more than 10 minutes ahead, or older than
  12 hours, are rejected.
