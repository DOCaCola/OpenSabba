# OpenSabba

OpenSabba is an experimental C++20 command-line client for Synology Active Backup for Business, targeting 64-bit Linux and Raspberry Pi Debian ARM64.

Implemented features include authentication/registration, background service operation, task discovery, full/incremental machine backup, snapshot tracking, durable upload resume/recovery, NAS events, regular-file/directory restore, HTTP CONNECT proxies, bandwidth policy and diagnostic export. Storage layouts, kernels and unattended recovery need deployment-specific validation.

Snapshots require the separate [synosnap fork](https://github.com/DOCaCola/abb-linux-agent), built for the running kernel. Its `master` branch contains the [read-ordering fix](docs/snapshot-read-ordering.md). Driver source/modules are not included.

## Quick start

1. Build and install the snapshot driver with DKMS ([instructions](docs/usage.md#1-install-the-snapshot-driver)).
2. Install the package from [GitHub Releases](https://github.com/DOCaCola/OpenSabba/releases):

   ```sh
   sudo apt install ./opensabba_1.0.1_arm64.deb    # or _amd64.deb on x86-64
   ```

3. Register the device with the NAS and start the service:

   ```sh
   sudo env XDG_CONFIG_HOME=/var/lib opensabba --connect --address nas.example --username backupuser
   sudo systemctl start opensabba
   sudo env XDG_CONFIG_HOME=/var/lib opensabba --status
   ```

4. Configure the backup task, schedule and retention in Active Backup for Business on the NAS. Backups and restores are started there.

## Documentation

- [Usage guide](docs/usage.md): installation, connecting, backups and restores, proxies, logout, diagnostics, service management, exit codes and troubleshooting.
- Manual page: `man opensabba` after installation; in a source checkout, `man -l man/opensabba.1.in`.
- [Raspberry Pi notes](docs/raspberry-pi.md), [command-line reference](docs/cli-parity.md), [authentication](docs/authentication.md), [proxy](docs/proxy.md).
- Design notes on snapshots, change tracking, transfers and recovery are in the `docs` directory.

## Build and test

Dependencies: C++20, CMake 3.20+, OpenSSL 3, LZ4 and Python 3.11+ for tests.

```sh
sudo apt install build-essential cmake libssl-dev liblz4-dev openssl python3 e2fsprogs xfsprogs lvm2 thin-provisioning-tools util-linux kmod udev
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j2
ctest --test-dir build --output-on-failure
```

Set `-DBUILD_TESTING=OFF` for product-only builds. Testing builds the uninstalled diagnostic executable `opensabba-lab`. The full Linux suite needs root, loop devices, device-mapper kernel targets and udev for its LVM/device-node fixtures; CI runs these in privileged containers with an owned ext4 loop root containing the Debian userspace, using root for LVM/device-node cases and an ordinary user for permission-denial tests. Filesystem specimen tests use e2fsprogs and xfsprogs. Debian packaging additionally needs `dpkg-dev` and `file`. Portable tests also build on Windows with MSYS2 UCRT64.

Zig ARM64 cross-builds use an external Debian ARM64 sysroot containing OpenSSL 3 and LZ4:

```sh
cmake -S . -B build-arm64 -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/linux-arm64-zig.cmake \
  -DZIG_EXECUTABLE=/path/to/zig -DOPENSABBA_ARM64_OPENSSL_ROOT=/path/to/arm64-sysroot \
  -DBUILD_TESTING=OFF
cmake --build build-arm64 -j2
```

No toolchain binaries are included.

## Releases

Download Debian 12 packages for arm64 (including 64-bit Raspberry Pi OS) or amd64 from [GitHub Releases](https://github.com/DOCaCola/OpenSabba/releases). Install the package for your architecture with:

```sh
sudo apt install ./opensabba_1.0.1_arm64.deb
```

Use the `amd64` package on x86-64. The separate synosnap driver is still required for snapshots. Release archives also include the binary, manual page, documentation, licenses and service/initramfs integration files. Packages declare shared-library dependencies plus util-linux and kmod; Optional LVM and initramfs integration use the suggested packages lvm2 and initramfs-tools. The Debian package enables the service and starts it once a confirmed session exists, stops it across upgrades, refreshes the initramfs through the initramfs-tools trigger, and removes its state on purge. Follow the [usage guide](docs/usage.md) after installing the driver.

See [release preparation](docs/releasing.md) for dry-run validation and the tag publishing process.

## License and notice

OpenSabba is licensed under the [Mozilla Public License 2.0](LICENSE) (MPL-2.0). Its Unicode-derived NTLM uppercase table uses [Unicode License v3](LICENSES/Unicode-3.0.txt). The separate driver has its own license.

OpenSabba is an independent project, not affiliated with or endorsed by Synology. Synology and Active Backup for Business are trademarks of Synology Inc.
