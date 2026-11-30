# Using OpenSabba

OpenSabba connects a Linux computer to Active Backup for Business on a Synology
NAS. You set up backup tasks, schedules, retention and restores on the NAS, just
as for the official agent. On the computer, OpenSabba registers the device and
runs a background service that takes snapshots and uploads full or incremental
images when the NAS asks for them.

This guide covers installation, connecting, day-to-day use and troubleshooting.
The same information in reference form is in the manual page (`man opensabba`).

OpenSabba is experimental. Test a restore before you rely on it.

## Requirements

- Debian 12 or 64-bit Raspberry Pi OS (Debian 12) on arm64, or Debian 12 on
  amd64.
- Root access. Machine backup reads block devices and manages snapshots.
- The `synosnap` snapshot driver, built for the running kernel (see below).
  With Secure Boot enabled, you must sign the module yourself with a key
  enrolled in the firmware; the build steps below do not sign it.
- Active Backup for Business on the NAS, a DSM account that may use it, and
  network access to the NAS on TCP port 5510, directly or through an HTTP proxy.
- Supported sources are ext2, ext3, ext4 and XFS filesystems on partitions or
  LVM logical volumes. Swap and unused space are handled automatically.

## 1. Install the snapshot driver

The driver is a DKMS kernel module from the
[abb-linux-agent fork](https://github.com/DOCaCola/abb-linux-agent). Its
`master` branch contains the [read-ordering fix](snapshot-read-ordering.md) and
the arm64 fix that OpenSabba needs.

Install DKMS and the headers for your kernel. On Raspberry Pi OS:

```sh
sudo apt install dkms git linux-headers-rpi-v8      # Pi 4 and earlier 64-bit kernels
sudo apt install dkms git linux-headers-rpi-2712    # Pi 5
```

On Debian amd64:

```sh
sudo apt install dkms git linux-headers-amd64
```

The headers metapackage keeps future kernels covered: DKMS rebuilds the module
automatically when a new kernel and its headers are installed. Check that
headers for the running kernel exist with `ls /lib/modules/$(uname -r)/build`.

Then build and install the module:

```sh
git clone https://github.com/DOCaCola/abb-linux-agent.git
sudo cp -r abb-linux-agent/build-tools/patches/synosnap /usr/src/synosnap-0.12.10
sudo dkms install synosnap/0.12.10
sudo modprobe synosnap
```

DKMS warns that the module's pre-install script is not executable; this is
expected and harmless. Afterwards `sudo dkms status` lists
`synosnap/0.12.10, <kernel>, <arch>: installed`, and `/dev/synosnap-ctl` exists.

## 2. Install OpenSabba

Download the package for your architecture from
[GitHub Releases](https://github.com/DOCaCola/OpenSabba/releases) and install
it with apt so dependencies are resolved:

```sh
sudo apt install ./opensabba_1.0.1_arm64.deb   # Raspberry Pi and other arm64
sudo apt install ./opensabba_1.0.1_amd64.deb   # x86-64
```

The package installs `/usr/bin/opensabba`, the systemd units, the initramfs hook
and this documentation. It enables `opensabba.service`, which starts once a
confirmed connection exists. It then rebuilds the initramfs, so change tracking
for the root filesystem survives reboots.

To build from source instead, see the [README](../README.md#build-and-test).
After `sudo cmake --install build`, enable the unit yourself with
`sudo systemctl enable opensabba`, and run `sudo update-initramfs -u`.

## 3. Connect to the NAS

The system service keeps its state in `/var/lib/opensabba`. Every command that
should act on the service's connection must use that location, which is why
the examples set `XDG_CONFIG_HOME=/var/lib`. Without it, `opensabba` uses the
invoking user's own state in `~/.config/opensabba`, which the service does not
see. A shell alias saves typing:

```sh
alias opensabba='sudo env XDG_CONFIG_HOME=/var/lib opensabba'
```

Connect, then start the service:

```sh
sudo env XDG_CONFIG_HOME=/var/lib opensabba --connect --address nas.example --username backupuser
sudo systemctl start opensabba
```

`--connect` asks for anything not given on the command line:

1. The password (without echo).
2. If two-step verification is enabled, the verification code. Pressing Enter
   at the `OTP retry` prompt cancels.
3. If the NAS certificate is self-signed or otherwise not trusted, its subject,
   issuer and SHA-256 fingerprint, with a question whether to proceed. Compare
   the fingerprint with the certificate in DSM. An accepted certificate is
   pinned; later connections warn if it changes.
4. The registration template chosen by the NAS administrator (destination,
   schedule, retention, transfer options), with `Confirm authentication? [y/n]`.
   Answering yes registers the device; it then appears under **Physical Server**
   in Active Backup for Business.

Stop the service before running `--connect` again, for example to switch to a
different account.

For unattended setup, `--quiet` (`-q`) skips all prompts. It needs the address,
user name and password on the command line, accepts the registration template
and accepts an untrusted certificate on first connection:

```sh
sudo env XDG_CONFIG_HOME=/var/lib opensabba -c -q -a nas.example -u backupuser -p 'secret'
```

A password given with `-p` is visible to other local users in the process list
while the command runs. Prefer the prompt where possible.

## 4. Check status

```sh
sudo env XDG_CONFIG_HOME=/var/lib opensabba --status
```

```text
Server address: nas.example              Username: backupuser
Last backup time: 2026-11-30 01:00       Next backup time: 2026-12-01 01:00
Service Status: Idle - Completed

Recovery portal: https://nas.example:5001/?launchApp=SYNO.SDS.ActiveBackupPortal.Application&launchParam=device_id%3D3
...
Retrieved service status successfully
```

The service state is `Idle` (with the last result), `Backing up...` or
`Restoring...` (with transferred size and speed), or `Error` with the reason
reported by the NAS. `--skip-portal` leaves out the recovery portal lookup.
`Cannot access synology-backupd` means the service is not running.

For details, read the service log:

```sh
journalctl -u opensabba -f
```

## 5. Backups and restores

Everything is controlled from Active Backup for Business on the NAS:

- **Backup scope.** The task's source type selects the entire device, the system
  volume or custom volumes. The service discovers current disks and volumes for
  each job, so there is nothing to configure locally.
- **Running backups.** Backups run on the task's schedule or when you click
  **Back up** in the console. Cancel them from the console as well. The first
  backup of a volume is full. Later backups upload only changed blocks, using
  the driver's change tracking, which also survives clean reboots.
- **Pre-freeze and post-thaw scripts** configured in the task run on the device
  around snapshot creation.
- **File and folder restore.** Restore files from the Active Backup for Business
  Portal (the recovery portal link in `--status`). Restores to the original
  device are carried out by the service.
- **Bare-metal restore.** Boot the device, or its replacement disk, from
  Synology's Active Backup for Business recovery media and restore the entire
  device or the system volume.

## 6. Change connection settings

`--reload` changes the server address or proxy settings and reconnects. The
account, token and device registration are kept, so this is the way to follow a
NAS that moved to a new address. The NAS must be the same one; a different NAS
is rejected.

```sh
sudo env XDG_CONFIG_HOME=/var/lib opensabba --reload --address nas.new.example
```

If the service is running, it applies the change without a restart.

## 7. Use an HTTP proxy

OpenSabba can reach the NAS through an HTTP proxy that supports the CONNECT
method. The connection to the NAS stays TLS-encrypted inside the tunnel.

```sh
sudo env XDG_CONFIG_HOME=/var/lib opensabba --connect --address nas.example --username backupuser \
  --proxy-address proxy.example --proxy-port 3128 --proxy-username alice
```

With `--proxy-username`, the proxy password is prompted for unless
`--proxy-password` is given. It is sent with Basic authentication, which the
proxy leg does not encrypt. The password is saved in the private session file,
so the service can reconnect unattended.

To change or remove the proxy later:

```sh
sudo env XDG_CONFIG_HOME=/var/lib opensabba --reload --proxy-address proxy2.example --proxy-port 8080
sudo env XDG_CONFIG_HOME=/var/lib opensabba --reload --proxy-username ''   # drop proxy credentials
sudo env XDG_CONFIG_HOME=/var/lib opensabba --reload --proxy-address ''    # connect directly again
```

See [proxy](proxy.md) for details.

## 8. Disconnect the device

```sh
sudo env XDG_CONFIG_HOME=/var/lib opensabba --logout
```

Logout asks for confirmation and for a NAS administrator's user name and
password (and verification code, if enabled). It stops the service, finishes or
cancels jobs owned by this device, releases snapshots, unlinks the device on the
NAS and removes the saved token. Backups already stored on the NAS are kept.
The device ID is kept too, so the NAS recognizes the computer if you connect it
again. In quiet mode, give the administrator account with `-u` and `-p`.

## 9. Collect diagnostics

```sh
sudo env XDG_CONFIG_HOME=/var/lib opensabba --export-log --output-file /tmp/opensabba-diag.zip
```

The archive contains service journals, recent activity and system information.
It leaves out tokens, passwords, verification codes and proxy secrets, but host
names, disk layouts and paths remain, so review it before sharing. Without
`--output-file`, it is written to the current directory as
`abb_debuglog_YYYYMMDD_HHMMSS.zip`. See [diagnostics](diagnostics.md).

## 10. Manage the service

The package runs the agent through systemd:

```sh
sudo systemctl status opensabba
sudo systemctl stop opensabba      # stop without disconnecting
sudo systemctl start opensabba
sudo systemctl restart opensabba
```

`opensabba-driver.service` loads `synosnap` before the agent starts; the agent
itself never loads or unloads the driver. Before each start, the unit runs
`opensabba service check`, which fails without a confirmed connection and
otherwise prints `ready`, `resume-required` (driver not loaded) or
`capture-recovery-required` (an interrupted capture will be recovered).

To run the agent without systemd, use `opensabba service run` (foreground,
stops on Ctrl+C) or `opensabba service start` (daemon, PID in
`/run/opensabba.pid`). Only one agent can use a state directory at a time.

Removing the package (`sudo apt remove opensabba`) stops and disables the
service and keeps `/var/lib/opensabba`. Purging (`sudo apt purge opensabba`)
deletes it. The driver is managed separately; remove it with
`sudo dkms remove synosnap/0.12.10 --all`.

OpenSabba does not update itself. Update requests from the NAS are acknowledged
and ignored. Install new releases with apt.

## Command summary

| Command | Short | Purpose |
| --- | --- | --- |
| `--connect` | `-c` | Sign in and register the device |
| `--reload` | `-r` | Change address or proxy settings and reconnect |
| `--status` | `-s` | Show connection and backup status |
| `--logout` | `-l` | Disconnect the device (needs an administrator) |
| `--export-log` | `-e` | Write a diagnostic archive |
| `--version` | `-v` | Print the version |
| `--help` | `-h` | Print an option summary |
| `service start\|run\|check` | | Run or check the background agent |

| Option | Short | Used with |
| --- | --- | --- |
| `--address HOST` | `-a` | connect, reload |
| `--username USER` | `-u` | connect, reload, logout |
| `--password PASSWORD` | `-p` | connect, logout |
| `--otp CODE` | `-o` | connect, logout |
| `--output-file FILE` | `-f` | export-log |
| `--quiet` | `-q` | connect, reload, logout, status, export-log |
| `--skip-portal` | | status |
| `--proxy-address HOST`, `--proxy-port N` | | connect, reload |
| `--proxy-username USER`, `--proxy-password PASSWORD` | | connect, reload |

Long options also accept `--option=value`.

## Exit status

| Code | Meaning |
| --- | --- |
| 0 | Success, or a confirmation was declined |
| 1 | Invalid command line, missing values or another error |
| 2 | The service is not running or not reachable |
| 3 | Connect or logout failed (sign-in rejected or NAS unreachable) |
| 4 | Reload failed, or the NAS identity differs from the saved one |
| 5 | No connection is saved |
| 7 | A prompt could not be read from the terminal |
| 8 | The state directory is not private to the current user |
| 9 | A saved state file could not be read |
| 11 | The user name given to `--reload` differs from the saved one |
| 12 | The NAS certificate changed and was not accepted |
| 13 | The NAS certificate is untrusted and was not accepted |

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `server rejected auth (code 4098): …` | Wrong user name or password. |
| `server rejected auth (code 4105): …` | The account may not use Active Backup for Business. Grant it the permission in DSM. |
| `server rejected auth (code 4106): …` | The device was removed on the NAS. Run `--connect` again to register it. |
| `No connection found` | No saved connection in this state directory. Check `XDG_CONFIG_HOME=/var/lib`, or connect first. |
| `Cannot access synology-backupd` | The service is not running. Check `systemctl status opensabba` and `journalctl -u opensabba`. |
| `cannot lock private session storage` | The service is running. Stop it before `--connect` or `service check`. |
| NAS: "the driver of the device isn't ready" | `synosnap` is not loaded. Run `sudo modprobe synosnap`, check `sudo dkms status`, and restart the service. After a kernel update, install the matching headers so DKMS can rebuild the module. |
| NAS: missed scheduled backups | The computer was off or the service was stopped at the scheduled time. |
| Every backup is a full backup | Change tracking was lost, for example after an unclean shutdown. The next backups are incremental again. |
| `env: opensabba: No such file or directory` | OpenSabba is not installed in the `sudo` path. Install the package, or use the full path. |

Other `--status` errors show the NAS's own message, such as a full destination
or an outdated package on the NAS.

## Files

| Path | Contents |
| --- | --- |
| `/var/lib/opensabba/` | Service state: connection, device ID, job journals, caches (root, mode 0700) |
| `~/.config/opensabba/` | State when run as an ordinary user without `XDG_CONFIG_HOME` |
| `/run/opensabba.pid` | PID of the daemon |
| `/etc/synosnap/` | Change-tracking reload records used at boot |
| `/usr/lib/systemd/system/opensabba.service`, `opensabba-driver.service` | systemd units |
| `/usr/share/initramfs-tools/hooks/opensabba`, `scripts/init-premount/opensabba` | Boot-time tracking restore |

More background: [authentication](authentication.md), [service](service.md),
[snapshots](snapshots.md), [task policy](task-policy.md),
[Raspberry Pi notes](raspberry-pi.md).
