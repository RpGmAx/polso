<p align="center">
  <img src="assets/polso.svg" width="120" alt="Polso's icon: an aqueduct with traffic going down and up under its arches">
</p>

<h1 align="center">Polso</h1>

<p align="center">
  Which program uses the network, how much, and what it talks to.
  <br><em>Polso is Italian for pulse: it takes the network's.</em>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screenshot-dark.png">
    <img src="assets/screenshot-light.png" width="820" alt="The main window: the rates of the network cards over the last minute, then Steam, Chromium, Claude and systemd-resolved with their rates and totals">
  </picture>
</p>

## Why

The connection is slow, and the system monitor says only that *something* downloads at
30 MB/s. Polso shows the rate of each program, its servers by name, and every connection
behind them: when an app downloads an update, you see where from.

## What it shows

- **Network**: what goes through the network cards (Wi-Fi, Ethernet), as the box sees it,
  over the last minute, 10 minutes or hour.
- **Programs**: rate in and out, a small graph of the last minute, the total since Polso
  started. An app is one line, whatever number of processes it runs; so is a service, a
  Docker container, a script or a Windows program under Wine. Programs quiet for 10 seconds
  fold away. The search finds a program by its name or by a server it talks to.
- **A program's detail**: its graph; its **servers** by name, each unfolding to its
  connections (protocol, ports, state, rates), closed ones greyed for 5 minutes; the ports it
  **listens** on; its **processes**.

Names come from what the program itself asked for: the DNS answer it received, or the
server name it sent when opening an encrypted connection. When neither was seen, a reverse
lookup gives a guess, shown as such (it can be turned off in the options).

## Without and with your password

Polso opens without asking for anything. The kernel already tells any user how many bytes
each TCP connection carried, so you see straight away the rates over TCP (most of the web,
downloads, updates) of the programs running under your account. A banner says the view is incomplete.

Everything else needs the kernel's help, which only root can ask for: UDP (video, calls,
games, the web over HTTP/3), system services, other accounts, very short connections, and
the names programs asked for. When you click **Allow**, Polso starts a small part of itself as
root through the system's password dialog (`pkexec`): the **probe**. The window itself always
runs with your rights.

The probe:

- counts the bytes sent and received by each connection (eBPF programs attached to the
  kernel's socket events), and notes which process opened it;
- reads DNS answers and the opening of encrypted connections (its first one or two
  packets), keeps the server name and nothing else;
- lists listening ports;
- sends this to the window once a second through a pipe, writes nothing to disk, and stops
  when the window closes.

It never blocks, slows down or changes any traffic.

If the password is not given, Polso carries on with the partial figures.

### On Windows

Windows asks at launch whether Polso may run as administrator (the usual prompt). As
administrator, Polso reads Windows' own network events (ETW): every program and service,
TCP and UDP, and the names their DNS queries returned. A service is one line, even when
Windows runs it inside a shared `svchost`. Here too nothing is blocked or changed, and nothing
is written to disk.

If you say no, Polso opens anyway with each program's connections and listening ports, but
no rates: Windows tells an ordinary account who talks to whom, not how much. **Allow** asks
again.

## Download

Linux (x86_64; the probe needs kernel 6.4 or later with BTF, as on every major distribution): `polso-x86_64.AppImage` from the
[releases](../../releases), then make it executable and open it. The first launch adds
Polso to the applications menu.

Windows (10 or Server 2016 and later, 64-bit): `polso-x86_64.exe` from the
[releases](../../releases). It is one file, with nothing to install. SmartScreen may warn about
a downloaded program it does not know yet: **More info**, then **Run anyway**.

## Build

You need Rust (stable). On Linux, also clang and the libbpf headers (`libbpf` on Arch,
`libbpf-dev` on Debian and Ubuntu).

```bash
cargo build --release              # target/release/polso
scripts/package.sh                 # dist/polso-x86_64.AppImage, needs appimagetool
POLSO_DEMO=1 cargo run             # the window with made-up figures, no password
scripts/package.sh windows         # dist/polso-x86_64.exe, on Windows or with mingw-w64
```

From Linux, the Windows build needs mingw-w64 and `rustup target add x86_64-pc-windows-gnu`.

Tests: `cargo test`. The probe's own tests need root:

```bash
test=$(cargo test --test probe_root --no-run --message-format=json \
  | jq -r 'select(.profile.test == true and .target.name == "probe_root") | .executable')
sudo "$test" --ignored --test-threads=1
```

On Windows, from a terminal run as administrator:
`cargo test --test probe_windows -- --ignored --test-threads=1`.

## Limits

- A program that resolves names over encrypted DNS (DNS over HTTPS, as some browsers do)
  and hides the server name of its connections (Encrypted Client Hello) shows addresses, or
  the guess of a reverse lookup.
- The probe needs Linux 6.4 or later; without it, only the view without the password is left.
- On Windows, names come from DNS only, and a program that ends within a second of its last
  bytes may show as a process number.
- Bytes are counted as programs send and receive them: headers and retransmissions are
  not, which is why the network card shows a little more than the sum of the programs.

## Licence

MIT. The kernel part (`ebpf/polso.bpf.c`) is MIT or GPL-2.0, as the kernel requires.
