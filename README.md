# cells-ctl

For a self-hosted installation, [prepare the controller](https://docs.cells.bitop.dev/docs/operators/installation)
and [register your first host](https://docs.cells.bitop.dev/docs/operators/hosts).
Set up the operator link before using fleet commands.

Rust CLI for Bitop Cells. This repository is named **cells-cli**; the binary is
**cells-ctl**. Clone cells-core, cells-controller and cells-runtime from
[bitop-cells](https://github.com/bitop-cells) as sibling directories; the
Cargo dependencies currently use paths. Run `cargo test --locked` here.

## Controller mode (current pilot)

With an enrolled identity and `~/.config/bitop-cells/link/enabled`, all live
commands, including `demo`, go to the [private controller](https://github.com/bitop-cells/cells-docs/blob/main/CONTROL-PLANE.md).
The controller enforces mutual TLS 1.3 and hybrid X25519MLKEM768. The CLI
will not fall back to SSH if this fails. `--host` then selects a registered
identity, not a network address. Try `cells-ctl hosts | jq` and
`cells-ctl demo --image ubuntu --shell`. Use a single controller per fleet.

## Development environments (controller mode)

`cells-ctl terminal ID` opens a real guest PTY (Ctrl-] disconnects).
Use upload ID LOCAL NAME, download ID NAME LOCAL and export ID NAME for
verified /work transfers. Capture a stopped Cell with image capture ID LABEL
and create an independent stopped copy with template FILE NAME. For limits
and examples see [development](https://github.com/bitop-cells/cells-docs/blob/main/DEVELOPMENT.md).
The opt-in dev-smoke.py test needs a dedicated empty pilot and an interactive
terminal driver; it fetches and verifies a signed Ubuntu archive index.

## Managed fleet (legacy SSH configuration)

With the [agents](https://github.com/bitop-cells/cells-agent) installed, add one
verified SSH alias per line to `~/.config/bitop-cells/fleet` (lowercase names
with digits and hyphens). The first alias wins exact ties. Use one operator
Mac; keep its placement database local. This is distinct from the single-slot
demo and offline simulator below.

```sh
cells-ctl hosts
cells-ctl demo --image ubuntu --shell  # exit deletes the temporary guest
id=$(cells-ctl run dev-01 --image ubuntu --class small --ttl 1800 | jq -er .id)
cells-ctl shell "$id"                  # exit leaves this named Cell running
cells-ctl stats "$id"
cells-ctl delete "$id"
```

See [FLEET.md](https://github.com/bitop-cells/cells-docs/blob/main/FLEET.md)
for resources, network testing, snapshots and limitations. The opt-in
`python3 tests/fleet-smoke.py` requires three empty test hosts and temporarily
drains one. Do not run it on a shared production fleet.

## From a Mac or another SSH client

Use the same source revision on both ends. Build `cells-cli` natively on each
machine (`cargo build --release --locked`) and put `target/release/cells-ctl`
in `~/.local/bin/` on both. Only the Linux host needs [KVM and pilot
assets](https://github.com/bitop-cells/cells-runtime). On the client use an
existing SSH alias for the trusted operator, with its host key already verified.

```sh
cells-ctl --host my-coder list
cells-ctl --host my-coder demo
```

To set a default, put **one SSH alias** in `~/.config/bitop-cells/host` on
the client. `--host` overrides it for one command. With that file in place:

```sh
cells-ctl demo             # automatic boot, guest command, restart, delete
cells-ctl --json demo      # machine-readable result (also used when piped)
cells-ctl demo --shell     # temporary guest command prompt
```

At `cell:/work$` try `uname -a`, `echo hello > message`, `cat message`, then
`exit` to delete the guest. Each line runs in a fresh BusyBox shell in `/work`;
files remain across commands, but `cd` and shell variables do not. This is
not a PTY. The guest has no network and can run for at most 15 minutes per
boot. Exit normally rather than killing SSH. On a connection failure, check
`cells-ctl list` before retrying and delete only the intended ID.

All live commands below also work from the client. `plan` and `sim` always
stay local. With no default host, Linux x86-64 uses the local runtime; other
platforms require an explicit target. There is no automatic failover. OpenSSH
uses a fixed remote entry point with host key checking and no agent, X11 or port
forwarding. Arguments are passed on stdin, not interpolated into a remote shell.
This is operator access, not a new authorization boundary. Do not share the
operator's SSH credentials with agents.

## Standalone pilot: real microVM

Requires a [prepared Linux x86-64 host](https://github.com/bitop-cells/cells-runtime).
Run as the trusted operator, not as root. The pilot does not use the controller.
On the prepared host, run:

```sh
cells-ctl demo | jq
cells-ctl list
```

The demo refuses an occupied slot, boots Linux, writes a proof in
`/work`, restarts the VM, reads the proof and deletes its own Cell.
Expect `restart_persisted: true`, `cleanup.state: "deleted"` and an empty list.
An interrupted demo may require manual deletion.

For a hands-on session, run these commands **instead of** the demo:

```sh
id=$(cells-ctl create | jq -er .id)
cells-ctl start "$id"
cells-ctl exec "$id" 'uname -a; df -h /work; echo hello > greeting'
cells-ctl stats "$id"
cells-ctl stop "$id"
cells-ctl status "$id"
cells-ctl start "$id"
cells-ctl exec "$id" 'cat greeting'
cells-ctl delete "$id"
cells-ctl list
```

Only `/work` survives a stop. Delete is destructive, requires the full ID,
and works for running and stopped Cells. A 15-minute per-boot safety stop
does **not** delete a manual Cell. Use `list` to recover its ID. No networking.
One short, trusted shell command per exec (1–1024 bytes, 10-second timeout,
64 KiB response limit including framing). The guest's combined output and
`exit_code` are in the JSON result; CLI success means the response arrived,
not that the guest command succeeded.

## PostgreSQL controller (link/v2)

Use `cells-ctl overview` to inspect hosts, inventory and recent operations.
Check inventory_error before treating cells as complete. Filter run/create by
--region, --zone, --pool, --arch or --trust. Use the labels in hosts; failed
matches never fall back to another site. Use `ID@generation` for conditional
commands. For scripts, generate a unique 32-character lowercase hexadecimal
request ID and persist it before `cells-ctl request ID run NAME`. A second
use is rejected. Inspect `cells-ctl operation ID`, `cells-ctl events [AFTER_SEQ]`
and inventory before retrying any uncertain result.

## Offline planner and SQLite simulator

These commands need no KVM, daemon or credentials. From this repository:

```sh
cargo build --locked
./target/debug/cells-ctl plan ../cells-core/examples/cell.json ../cells-core/examples/fleet.json
db="$(mktemp -d)/fleet.sqlite"
sim() { ./target/debug/cells-ctl sim "$db" "$@"; }
sim init ../cells-core/examples/fleet.json
sim capacity
id=$(sim create run-1 ../cells-core/examples/cell.json | jq -er .cell.id)
sim stop "$id" 1
sim start "$id" 1
sim offline coder-02
sim delete "$id" 2
sim online coder-02
sim get "$id"
sim capacity
```

A simulated delete can return `deleting` until the host reconnects. Simulated
expiry runs on the next command. A create retry replays the original record.
The offline planner also accepts `-` for the request on stdin and exits 0
for a valid but unschedulable plan. Check the JSON status; bad input and
host failures return JSON errors on stderr and exit 2.

## Planner-only guest build

Use `cargo build --locked --no-default-features` for a planner without
management commands, the simulator, SSH, KVM or controller clients. The
standard CLI still enables all commands. Both builds use the same
`plan` function. Run `./check` to exercise the same placement cases on both.

For a reviewed project, run `./build-planner /path/to/cargo/registry /private/new-build`
from this checkout. Use the local Linux amd64 Rust 1.98.1 image pinned in
the script and a prefilled crates.io registry for this lockfile. The script
reads each sibling at HEAD, ignores uncommitted edits and builds with the
network disabled. Inspect the recorded revisions. Only cells-cli and
cells-core supply product code in this build. Cargo resolves manifests
for the disabled controller and runtime dependencies.

Use the [planner verifier](https://github.com/bitop-cells/cells-mcp#offline-planner)
to package the signed Linux binary with `verify-planner.sh` and the five
committed JSON fixtures. It runs simulated inventory through the real
planner inside the guest. A passing task returns `plan.json` after checking
placement, an unschedulable request and rejection of invalid input.

## One-time local text preview

Run `cells-ctl preview ID 8080` with a full Cell ID and a port from 1024
through 65535. The current operator needs the v2 controller link and a
running private Cell. Open the printed URL directly in a clean browser
profile on this machine. Keep it out of logs and chat. Anyone on the
machine with the URL can use the link until it expires. A browser may
save it in history.

The CLI listens on a random IPv4 loopback port for up to 60 seconds or
the remaining lease, whichever is shorter. It refuses cookies, credentials,
foreign origins and embedded requests. One valid GET consumes the link,
even if the guest fails. The controller fetches only `/` through the
pinned Cell generation. The client checks status before and after that
fetch. It displays up to 64 KiB as plain text, discarding upstream
headers. HTML, scripts and subresources do not run. No public route is
created. Press Ctrl-C to end a waiting preview.

With `--json`, read the first line for `url`, `cell`, `port` and `seconds`.
Keep the process running until the request completes. Exit code 2 means
the preview failed or timed out.

### Check the preview with Chromium

With Python Playwright and its Chromium browser already installed, run
this optional test from the CLI checkout. Confirm the output reports
one passing test.

```sh
cargo test --offline --locked --bin cells-ctl preview::tests::chromium_one_use_text_preview -- --ignored --exact
```

The test starts the CLI preview listener on a random loopback port and
supplies a fictional response in place of the controller fetch. A request
with a cookie gets a 403. A clean browser context displays the literal
script and image markup without executing it or requesting an image.
Opening the link again fails. This check uses no Cell or fleet identity.

## Bounded HTTP reads and interactive previews

Both commands require the same operator connection, full Cell ID, running
private generation and port range as the text preview. Each fetch checks
the Cell before and after the read. The shorter of 60 seconds and the
remaining lease bounds the entire session.

- `cells-ctl forward ID 3000 3` accepts up to three authenticated
  `GET /` requests on random IPv4 loopback. Choose 1 through 8 reads.
  With `--json`, the first line includes `url`, `token`, `cell`, `port`,
  `requests` and `seconds`. Send the token as a Bearer credential to
  that URL only. Keep it out of shell arguments and logs. A failed guest
  fetch ends the session. There is no arbitrary TCP or header forwarding.
- `cells-ctl preview-app ID 3000` opens one reviewed HTML response
  (up to 64 KiB) inside a fresh offline Chromium window. Inline scripts
  and styles can run. Keep the document self-contained. Never enter
  credentials or open untrusted code. The viewer requires Python 3 with
  Playwright, Chrome on macOS or sandboxed Chromium on Linux. It opens
  no listener and provides no JSON mode. Once delivered, the local
  document stays visible until the window closes or the deadline passes,
  even if the Cell stops.

Run `python3 -B tests/app_preview.py` and
`cargo test --locked --bin cells-ctl preview::app:: -- --include-ignored`
with Playwright Chromium installed to check interactivity and shutdown.
These fixtures use inline test content and never contact the fleet.

## Temporary project networks

This source-only operator pilot connects existing private AMD64 Cells on
the two designated lab workers. It needs a trusted Mac with the v2 operator
CLI, pinned SSH host keys, Unix socket forwarding and worker administration
rights. Workers need Python 3.11 or later and systemd. Keep these privileges
away from the coding agent. Use only disposable Cells and synthetic data.

For a three-tier project, set the variables below to full Cell IDs with
their current generation, for example `c-…@1`. Each allowed edge fixes a
source, destination and TCP port. Omitted edges have no listener.

```sh
python3 -B tools/cells_network/run.py --ctl "$CLI" --project shop \
  --cell "web=$WEB" --cell "api=$API" --cell "db=$DB" \
  --allow web:api:8000 --allow api:db:5432 --seconds 180 --private-only
```

Use `192.0.2.1` as the guest DNS server. The web Cell can resolve
`api.shop.cells.internal` and connect to port 8000. The API can resolve
`db.shop.cells.internal` and connect to port 5432. Each answer points at
the caller's own isolated gateway with a zero TTL. The listener enforces
the destination even if the guest skips DNS. The application must listen
on its guest interface and provide its own authentication.

The helper accepts up to four Cells, one incoming and one outgoing edge per
Cell, and ports 1024 through 65535 except 3128. Traffic crosses the Mac
over two SSH connections. The trusted operator can observe the stream.
There is no public listener. The helper leaves guest configuration alone.

Omitting `--private-only` also starts a CONNECT proxy. Set
`https_proxy=http://192.0.2.1:3128` inside the guest and provide a trusted
public CA bundle. The proxy accepts DNS names on port 443, rejects protected
names and nonpublic IPv4 answers, and connects to a checked numeric address.
Use repeatable `--block IPV4` for sensitive public addresses. Guest clients
must verify TLS. This proxy cannot enforce an application protocol within
the tunnel or block data transfers to arbitrary public services. It adds no
default route. Existing MCP sandbox and task policies stay unchanged.

Keep the command running. Ctrl-C withdraws the network and leaves the Cells
intact. The deadline is the earlier of the requested 30–600 seconds and
the first Cell expiry. Workers check the local VM and shut down on a stale
heartbeat after 18 seconds. A lost controller or SSH connection stops
renewal. The short-lived keeper removes temporary state even after a
disconnect. Check worker cleanup if the command exits abnormally.

`./check` exercises policy and lifetime rules offline. The separate
`tests/project_live.py` requires explicit `--live`, an empty pilot,
`--ctl` with the verified CLI, `--ca` with a public PEM bundle, and
Playwright with Chromium. It launches three ten-minute Cells, downloads
Ubuntu packages, removes proxy access, tests the private application in
an offline browser, withdraws the links and checks deletion receipts.
