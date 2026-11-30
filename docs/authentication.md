# Authentication and saved sessions

```sh
opensabba --connect --address NAS_HOST --username USER
opensabba --status
```

The password prompt disables echo. `--password` and `--otp` accept explicit values; command-line values are visible in the process list while the command runs. Without OTP the first request sends an empty code. Responses 4101/4102 permit one interactive retry; Enter cancels. Password failures, 4103 and a second OTP rejection stop. Failure preserves the saved session/device identity.

Quiet connect requires address, username and password, never prompts and does not retry.

```sh
opensabba --connect --address NAS_HOST --username USER --password PASSWORD --quiet
```

Connect confirms the selected registration template. Registration uses `temp_device.backup_type`, `task_template.id` or zero, and connection type `backup`. Driver readiness is advertised only after local preflight.

The store defaults to `~/.config/opensabba`; absolute `XDG_CONFIG_HOME` replaces the base. `identity.pstream` retains the device UUID; `session.pstream` holds endpoint, account, token, NAS identity and registration policy. NAS passwords/OTPs are never saved. [Proxy](proxy.md) credentials may be retained for unattended use.

Directory mode is 0700 and file mode 0600, owned by the effective user. Reads reject symlinks, nonregular files and multiple links. Atomic replacement and synchronization protect writes. Concurrent writers fail. Tokens are unencrypted and rely on permissions; status/diagnostics omit them.

Certificates trusted by the system store are accepted. Otherwise interactive approval displays subject, issuer, reason and SHA-256 fingerprint, and the approved certificate is pinned. Quiet initial connect accepts and pins the certificate. Later CA-verified renewal is accepted; untrusted replacements need interactive review. Token authentication verifies NAS identity first; changed identity or malformed replies cannot replace the session.

The service saves rotated tokens before continuing. A lost reply may require password login if the old token was retired. [Logout](logout.md) authorizes an administrator and resolves owned work before deleting the session.
