# Architecture

## Shape

smolbento is one Rust binary that drives the `smolvm` CLI. It doesn't link smolvm as a library.
Doing so would mean shipping libkrun and signing our binary with Apple's hypervisor entitlement.

```
bento ── clap CLI (mirrors sbx) ── sandbox logic ── Runner ──> smolvm ──> microVM
```

The smolvm it drives is the release pinned in `smolvm.lock` (version and SHA-256 per platform, built
into the binary). The first command that runs smolvm downloads it, checks the checksum and unpacks
it into `~/.smolbento/engine/<version>/`. Every call sets `SMOLVM_DATA_DIR=~/.smolbento`, so
smolbento's machines stay apart from a smolvm you run yourself.

All smolvm calls go through the `Runner` trait in `src/smolvm/`. The real runner parses smolvm's JSON
output and errors. Tests swap in a fake runner and assert the exact smolvm command lines.

Built-in agents are sbx's published kits, `docker.io/sbx/<agent>:latest`; `src/agents.rs` lists only
their names. A kit change reaches users at their next create. The kit builder's image
(`BUILDER_IMAGE`, the `shell` kit as a plain image) is pinned by digest; Renovate bumps it.

Interactive commands (`run`, `exec -it`) pass the terminal straight to `smolvm machine exec`, so raw
mode, resizes and colours work unchanged.

## State

smolbento has no database. A sandbox is a smolvm machine named `sbx-<name>`. Its agent, workspaces,
creation time and Docker flag are labels set at create. `bento ls` is `smolvm machine ls --json`, filtered
to machines with an `sbx.name` label.

Global files are listed in [Configuration](configuration.md#files). On headless Linux and in CI, where no
OS keychain is usable, secret values go in a 0600 file.

## Lifecycle

**Create** makes one `smolvm machine create` call: agent image, workspaces at their host paths, CPU and
memory, published ports, labels, and a `sleep infinity` workload that keeps the VM up between sessions.
Every sandbox uses the `virtio-net` backend, which live policy and port changes need.

The workload user is the session user (`agent`, or a workload kit's image user). smolvm maps the
workspace to that user through an idmapped mount, so the agent can write it and its files stay yours on
the host.

**Start** runs `smolvm machine start`, then setup steps as root in the VM. Docker-enabled sandboxes get
the shipped `docker` kit (`--kit docker` on any image), a single `dockerd@1`
request. smolbento starts `dockerd` on every start, before the startup steps (`src/sandbox/engine.rs`).
Its data lives in `/var/lib/docker` and `/var/lib/containerd`, each on a disk file of the sandbox's own that `recreate` keeps (or, with `docker.keepOnRecreate` off, on the VM's storage disk), since Docker's storage can't sit on an overlay.

**Run** creates and starts as needed, then execs the agent as `agent` in the workspace. A v3 workload
kit's agent runs as its image user through `/bin/bash`. While attached, the session writes
`~/.cache/smolbento/sessions/<name>/<pid>`, as `exec` and `ssh proxy` do. On exit `run` removes that file and stops the sandbox if no
other session is live, unless the sandbox was started with `run -d`.

## Code map

| Path | Responsibility |
|---|---|
| `src/main.rs` | Entry point; maps errors to exit codes |
| `src/cli/` | Command definitions mirroring sbx, and their handlers; `upload_pack.rs` is the hidden `_upload-pack` that clone remotes run |
| `src/ctx.rs` | What every command gets: paths, settings, smolvm, stdio |
| `src/provision/` | Create and start: binds policy, secrets and kits; `builder.rs` is the kit builder sandbox |
| `src/smolvm/` | `Runner`, the typed client, JSON types, the test fake |
| `src/sandbox/` | Names, labels, create plan, start steps, guest identity, kit steps, sessions, options |
| `src/agents.rs` | Built-in agent names → sbx's published kits; retired agents |
| `src/workspace/` | Workspace paths and mounts; `clone.rs` is clone mode on the host |
| `src/config.rs` | Paths and settings |
| `src/policy/` | Network rules, presets, compilation to smolvm flags |
| `src/egress/` | Hosted egress: the per-sandbox `_serve egress` process that enforces network and request rules and swaps secrets |
| `src/secrets/` | Secret sources, stores, resolution at start |
| `src/kits/` | Kit files: load, resolve, compose the image, apply; registry pulls |
| `src/env/` | `sbxenv.yaml` environment files |
| `src/skills/` | The shared skills store |
| `src/templates.rs` | Saved templates |
| `src/mcp/` | Registered MCP servers, and what `--static-mcp` applies at create |
| `src/bridge/` | Host services: browser and clipboard shims, login relay, socket listener |
| `src/host_service/` | launchd and `systemd --user` units that own a sandbox's agent and bridge sockets and run `_serve` per connection; the orphan sweep |
| `src/ssh_agent/` | SSH agent forwarding: grants, label, filtering proxy |
| `src/ssh/` | The `~/.ssh/config` block `setup ssh` manages; the SSH server `ssh proxy` runs (sessions on a pty, `-L` forwards) |
| `src/util.rs` | Leaf helpers: shell quoting, hashing, size parsing |
| `src/log.rs` | `SMOLBENTO_LOG` and `-D`: step spans and timings on stderr |
