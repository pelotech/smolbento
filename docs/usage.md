# Usage

Everyday tasks: run and create sandboxes, work inside them, and clean up. Examples use `bento`;
`sbx` is the same program. Kits, network policy and environment files have their own pages
([index](README.md)).

## Run an agent

```sh
cd ~/code/myrepo
bento run claude
```

`run` creates the sandbox if needed, starts it if stopped, and attaches you. The sandbox is named
`<agent>-<directory name>` (here `claude-myrepo`), so the same agent in the same directory
reattaches. It exits with the agent's exit status.

When `run` exits, the sandbox stops, unless another `run`, an `exec` or an SSH connection still uses
it; it then runs until a later `run` exits or you stop it. Its disk is kept, so the next `run`
resumes where the agent left off. `create` makes a sandbox that runs until you stop it.

| Form | Effect |
|---|---|
| `bento run claude` | Sandbox for the current directory |
| `bento run claude ~/code/api ~/code/docs:ro` | First path is the workspace; more paths are mounted; `:ro` is read-only |
| `bento run --name claude-myrepo` | Reattach by name |
| `bento run --name review claude .` | A second sandbox on the same directory |
| `bento run -d claude` | Start and leave running; prints the name |
| `bento run --rm claude` | Delete on exit (kept, with a warning, while another `run`, an `exec` or an SSH connection uses it) |
| `bento run claude -- -c` | Pass arguments to the agent |

Two directories with the same name (`work/infrastructure` and `oss/infrastructure`) would
get the same default name. Without `--name`, `run` and `create` refuse a name another directory's
sandbox holds and suggest one with the parent directory
([Troubleshooting](troubleshooting.md#sandbox-name-already-used-by-another-workspace)).
`bento settings set sandbox.autoName true` takes the suggested name instead. Either way, a later
`bento run claude` in that directory finds its sandbox by the directory, whatever it's called.

### Agent arguments

Arguments after `--` are **appended** to the agent's default command if the first one starts with
`-`. Otherwise they **replace** its flags. `bento run claude -- -c` runs `claude
--dangerously-skip-permissions -c`.

### Agents

Each built-in agent is the kit sbx publishes for it, `docker.io/sbx/<agent>:latest`: `claude`,
`codex`, `copilot`, `cursor`, `devin`, `docker-agent`, `droid`, `kiro`, `opencode` and `shell`. The
kit brings the agent's image, command, network rules, credential hosts, settings (for `claude`:
the workspace trust and permission prompts, `--kit-arg model=…`, `--kit-arg reasoningEffort=…`),
agent file and skills directory, so agents are set up as in sbx and stay current. The first create
of an agent pulls its kit, which takes a minute or two; later creates use the kit cache, and ask
the registry for a newer kit once a day (`--pull always` asks now, `--pull missing` never does).

`-t <image>` keeps the agent's kit and replaces its image; the image needs the kit's user (`agent`).

An agent kit's subscription login (`claude`'s claude.ai account) happens inside the sandbox, and
its tokens stay there. With an API key set (`bento secret set anthropic`), the key stays on the
host and the agent uses it.

`gemini` is retired for new sandboxes. Use the `antigravity` kit (`bento create
docker.io/sbx/antigravity:latest .`) or `docker.io/sbx/gemini-kit:latest`. In an environment file,
keep `agent: gemini` and add the gemini kit to `kits:`.

## Create without attaching

```sh
# create and start; workspace = current directory
bento create claude .
# no path: no host directory mounted
bento create shell
# extra paths: read-only, or mounted at another path in the sandbox
bento create claude . ~/docs:ro ~/data:/workspace/data:ro
```

The first path is the main workspace. It's always mounted at its host path, and it names the
sandbox. Each extra path can take an absolute `:TARGET`, where it's mounted inside the sandbox,
and `:ro` makes it read-only. In an environment file, that's `target:` on an
`additionalWorkspaces` entry.

A path inside the sandbox can only have plain ASCII characters, without `"` or `:`. So a folder such as
`~/projets/été` can't be the main workspace: rename it, or add it as an extra path with a
`:TARGET`, after another folder (`bento create claude ~/empty ~/projets/été:/data`).

If a `create` is interrupted (Ctrl-C, a closed terminal), its setup steps never finish. Other
commands then refuse the sandbox: `bento rm` it and create it again.

`run` and `create` print their steps (SANDBOX, KITS when a kit was pulled or built, IMAGE, SETUP),
then `Created sandbox NAME`; `create` adds `try: bento run --name NAME`. On a terminal each step
redraws with a spinner and a pull percentage. Without one, each step prints a line when it starts
and when it ends. An image smolvm has cached doesn't pull (see
[`smolvm.image-cache-size`](configuration.md#settings)).

Scripts that capture output (`name=$(bento run -d …)`) pass `--no-progress`, which also hides the
`Created` and `try:` lines, so `run -d --no-progress` prints only the name. `--no-input`, on any
command, never prompts: a command that would ask fails and names the flag to use.

| Option | Meaning |
|---|---|
| `--name NAME` | Letters, digits, `-` and `.`; at least 2 characters |
| `-w, --workdir DIR` | `run` only: start the session in `DIR`, absolute or relative to the workspace; applies on a re-attach too |
| `--cpus N` | `0` or unset: all host CPUs, up to 16 (the most a sandbox can have) |
| `-m, --memory SIZE` | Such as `4g` or `512m`. Default: half of host memory, from 512 MiB to 32 GiB |
| `-e, --env KEY=VALUE` | A bare `KEY` copies the host's value |
| `--env-file FILE` | `KEY=VALUE` lines |
| `-p, --publish [[127.0.0.1:]HOST:]PORT[/udp]` | Published on `127.0.0.1`; with no host port, a free one is picked, and a new one at each start |
| `-t, --template TEMPLATE` | Another image, or a saved [template](kits.md#templates) |
| `--clone` | The agent works on its own clone of the repo ([Clone mode](#clone-mode)) |

Other create-time options have their own sections: `--kit` ([Kits](kits.md#kits)), `--mount` ([Kit
host mounts](kits.md#kit-host-mounts)), `--deny-network` ([Network
policy](network-and-secrets.md#network-policy)), `--skills` ([Sharing the
store](kits.md#sharing-the-store-with-a-sandbox)) and `--static-mcp` ([MCP
servers](kits.md#mcp-servers)). These options are fixed at create. To change one, `rm` the sandbox
and create it again. To keep the options, use [`bento recreate`](#recreate-a-sandbox).

## Clone mode

```sh
cd ~/code/myrepo
bento run --clone claude .
```

The agent works on a clone of your repo. Your checkout is mounted read-only at
`/run/sandbox/source`, and on first start it's cloned to the same path on the sandbox's own disk.
The clone survives stop and start and is writable, so `:ro` on a `--clone` workspace is ignored.

The agent's commits come back through a remote named `sandbox-<name>`. Only branches come back; tags
stay in the sandbox (`--no-tags`).

```sh
git fetch sandbox-claude-myrepo
git log sandbox-claude-myrepo/main
# or check out, cherry-pick, …
git merge sandbox-claude-myrepo/main
```

The clone starts from your repo's `HEAD` (for a linked worktree, its branch, or its commit when
detached). If that checkout fails, it starts from the source repo's default `HEAD` with a warning.
Uncommitted changes aren't carried over.

Remotes are copied on every start, except local-path and `file://` ones, and HTTPS user names and
tokens are left out. SSH remotes have no keys in the sandbox, so push over HTTPS with `bento secret
set github`. A remote the agent changed is reset to your URL. The agent can still read your whole
`.git`, so keep credentials out of it ([Security](SECURITY.md#workspaces-clones-and-forks)).

- `run` fetches `sandbox-<name>` on exit and prints git's summary. Turn it off with `bento settings
  set clone.fetch-on-exit false`. A failed fetch only warns, and `--rm` then keeps the sandbox, as it
  has the only copy of the commits. The automatic fetch checks objects (`fetch.fsckObjects`) and
  doesn't recurse into submodules. When the agent left no branch checked out (a detached `HEAD`, or
  a rebase that stopped), its last commit comes as `sandbox-<name>/detached-head`. A `git fetch` of
  your own brings only branches: add `HEAD` to it for that commit (`git fetch sandbox-<name> HEAD`).
- Any fetch from a stopped clone sandbox starts it, fetches, and stops it again. That includes `git
  fetch --all`, `git remote update` and an IDE's background fetch. If a fetch overlaps a `run` exit
  and leaves the sandbox running, `bento stop <name>` stops it.
- A failed clone fails the start with git's error, and the sandbox from a failed first start is
  removed. Fix the cause and rerun `create` or `run`.
- `bento rm`, `prune` and `reset` remove the `sandbox-<name>` remote and its branches. To keep a
  branch: `git branch keep sandbox-<name>/main`.
- `run --rm` keeps the remote, so fetched commits survive; later fetches fail. Remove it with `git
  remote remove sandbox-<name>` when done.

Limits: `--clone` needs a workspace in a git repository and git 2.31 or newer on your machine. The
repository can't borrow objects from another one (`git clone --shared` or `--reference`). The
image needs git too; the built-in images have it, and with `-t` pick one that does. `git fetch`
runs `smolbento _upload-pack <name>`, so `smolbento` must be on your `PATH`.

### Several repos

```sh
bento run --clone claude ~/code/api ~/code/web ~/code/lib:ro ~/notes
```

Every writable workspace that is a repo's top folder is cloned the same way: `api` and `web`
here. Each repo gets its own `sandbox-<name>` remote, so `git fetch sandbox-claude-api` works in
both checkouts, and `run` fetches all of them on exit. Several sandboxes can share the same
repos, each with its own copies and remotes.

Anything else is mounted as you gave it. Here that's `lib` (`:ro`) and `notes`, which isn't a
repo. So is a folder inside a repo that isn't its top, such as `~/code/api/data`. In an
environment file, `workspace.clone: true` covers the `additionalWorkspaces` the same way.

Create refuses:

- two workspaces from the same repo, such as two worktrees of one repo;
- a workspace or `--mount` inside a cloned repo, such as `~/code/api` with `~/code/api/data`;
- a writable folder that contains a cloned repo, or sits inside one (or its `.git`), which would
  leave that repo live;
- a writable folder that contains a `:ro` workspace, which would make it writable after all.

## Fork

```sh
# one copy: claude-myrepo-fork-1
bento fork claude-myrepo
# three copies, for parallel attempts
bento fork claude-myrepo --count 3
# pick the copy's name
bento fork claude-myrepo --name claude-try-b
```

`fork` copies a running sandbox (memory, processes and disk) and prints the new names, one per line.
A sandbox with [kit volumes](kits.md#kit-volumes) can't be forked, and neither can one that keeps
Docker's data on its own disks (the default: set `docker.keepOnRecreate` to `false` before creating
it).
A stopped sandbox is started first. Copies are copy-on-write, so they're quick and small. After that
they diverge. A file written in one isn't seen in the others or the original.

Use forks for parallel attempts or as an undo point. Fork before risky work, and if it goes wrong,
`bento rm` the copy and fork the original again.

- A fork uses its original's sandbox secrets (its own wins), then the global ones. It gets a copy of
  the original's per-sandbox policy rules, which you can change per fork. `bento secret ls --sandbox
  FORK` lists the original's secrets too.
- A clone fork has its own remote: `git fetch sandbox-claude-myrepo-fork-1`.
- `bento rm` of a sandbox with forks fails unless the forks go in the same command. `prune` and
  `reset` remove forks first; `prune` keeps a stopped sandbox while it has forks.
- `bento ls --json` shows `fork_of`. Published ports get new host ports; see `bento port ls <fork>`.

Limits: only clone sandboxes and sandboxes without a writable host folder can be forked (`:ro`
workspaces are fine). Forks of forks aren't supported; fork the original. A sandbox started while
`fork.enabled` was off needs one restart (`bento stop NAME && bento start NAME`) first.

If you don't use fork, run `bento settings set fork.enabled false` (applies from each sandbox's next
start). Clone and mountless sandboxes otherwise start branchable, which holds idle memory that smolvm
doesn't return to your machine and carries a Linux secret-exposure risk ([Security](SECURITY.md)).

## Run commands inside

```sh
bento exec claude-myrepo git status
# interactive shell
bento exec -it claude-myrepo bash
bento exec --privileged claude-myrepo apt-get install -y ripgrep
bento exec -u root -w /tmp -e DEBUG=1 claude-myrepo env
```

`exec` starts a stopped sandbox first and runs as `agent` in the workspace, unless you pass `-u` or
`-w`. `--privileged` runs as root. It exits with the command's status.

The agent and every `exec` see sbx's sandbox variables (`SANDBOX_NAME`, `WORKSPACE_DIR` and the
rest). Your `-e` wins, except for `SANDBOX_NAME`, `SANDBOX_ID`, `WORKSPACE_DIR` and `IS_SANDBOX`,
which the sandbox sets. The full list: [sbx
compatibility](sbx-compatibility.md#sandbox-environment).

## Use an agent from your editor

Editors that speak the [Agent Client Protocol](https://agentclientprotocol.com/) (ACP), such as Zed
and the JetBrains IDEs, can use an agent that runs in a sandbox. Create the sandbox with your project
folder, then have the editor run the agent with `bento exec -i`. In Zed's settings:

```json
{
  "agent_servers": {
    "OpenCode in bento": {
      "type": "custom",
      "command": "bento",
      "args": ["exec", "-i", "my-sandbox", "opencode", "acp"]
    }
  }
}
```

| Agent | Command in the sandbox |
|---|---|
| `antigravity` | `agy acp --dangerously-skip-permissions` |
| `copilot` | `copilot --acp` |
| `cursor` | `cursor-acp cursor-agent --force acp` |
| `devin` | `devin-cli acp` |
| `docker-agent` | `docker-agent serve acp default` |
| `droid` | `droid exec --output-format acp` |
| `kiro` | `kiro-cli acp` |
| `opencode` | `opencode acp` |

- Use `-i`, not `-it`: a terminal would mix other text into the protocol.
- Open the same folder in the editor as the sandbox has: it's at the same path in both.
- Set the agent's key, or sign in with `bento run` first; otherwise it answers "Authentication
  required".
- A stopped sandbox starts by itself. If the editor is killed rather than closed, the agent can keep
  running in the sandbox until you stop it.
- If the editor doesn't find `bento`, give its full path (`which bento`).

## SSH into a sandbox

```sh
# once: adds a managed block to ~/.ssh/config
bento setup ssh
# a shell in the workspace
ssh claude-myrepo.sbx
ssh claude-myrepo.sbx git status
# reach a port inside the sandbox
ssh -L 8080:localhost:3000 claude-myrepo.sbx
# removes the block
bento setup ssh remove
```

`ssh NAME.sbx` starts a stopped sandbox, and fails for one that doesn't exist (create it first). It
runs as the sandbox's session user (`agent`) in the workspace, like `exec`. Nothing is installed in
the sandbox and there is no key or password: `ssh` runs `bento ssh proxy` for that one connection, so
only you can use it.

VS Code Remote-SSH can use `ssh NAME.sbx` as the host. The sandbox needs network access (per your
policy) to download VS Code's server. This is untested.

Limits: port forwarding (`ssh -L`) reaches `localhost`, `127.0.0.0/8` and `::1` inside the sandbox
only, and needs `nc` or bash there. SFTP (which `scp` uses by default), agent forwarding, X11 and
remote forwarding (`-R`) are refused; use `bento cp` or `scp -O` for files. The config block: [sbx
compatibility](sbx-compatibility.md#ssh).

## Browser and clipboard

```sh
# inside the sandbox
# opens in your host browser
xdg-open https://github.com/login/device
# or xclip, xsel, pbcopy, clip.exe
git diff | wl-copy
```

The sandbox opens URLs in your browser and uses your clipboard when its kit asks to, whenever it
runs. Both use [host services](#host-services).

- URLs open from a sandbox whose kit asks to (`open-url@1`). Of the built-in agents, `copilot`,
  `docker-agent` and `shell` don't ask. To let every sandbox open them:
  `bento settings set browser.always true`. It works at once, in sandboxes that already run too.
- Only `http://` and `https://` URLs without a login in them open, at most 10 a minute per sandbox. A
  URL that doesn't open is printed (`Open this URL in your browser: URL`), and `xdg-open` fails.
- A sandbox gets your clipboard when its kit asks for it (`clipboard@1`): create it with
  `--kit clipboard`. It then reads what you copied (`pbpaste`, `wl-paste`, `xclip -o`, `xsel -o`)
  and copies for you to paste (`pbcopy`, `wl-copy`, `xclip`, `xsel`, `clip.exe`), text and PNG
  images, up to 8 MiB. A kit of your own can ask for less, such as
  `read: [image/*]` and `write: []` to paste screenshots in and nothing else.
- While it has the clipboard, a sandbox can read whatever you last copied at any moment, passwords
  included, and replace it. Give it only to workloads you trust.
- `bento settings set clipboard.always true` gives every sandbox the whole clipboard, and
  `bento settings set clipboard.enabled false` takes it from all of them. Both work at once, in
  sandboxes that already run too.
- A Linux host needs `wl-clipboard` or `xclip`, and there's no clipboard over SSH. A kit that
  requires the clipboard is refused there. A copy that isn't allowed, or made when nothing serves
  the socket, fails ([Troubleshooting](troubleshooting.md#failed-to-write-host-clipboard)).
- Browser logins work. For a `redirect_uri` of `http://localhost:PORT/…` or
  `http://127.0.0.1:PORT/…`, bento listens on your `127.0.0.1:PORT` for 10 minutes and relays the
  callback. If another program holds that port, it warns and still opens the URL.
- Over SSH without a forwarded display (Linux: no `DISPLAY` or `WAYLAND_DISPLAY`; macOS: always over
  SSH), URLs are printed instead.
- `bento settings set browser.enabled false` stops URL opening and the login relay. Copying still
  works.
- The shims need `curl` in the image. `BROWSER` names `xdg-open`, so agents such as Claude Code's
  `/login` open the browser.
- Forks don't get units or shims; they use the parent's bridge while the parent is served.

Limits: the login relay takes at most 4 ports per session. A callback with a body
(`response_mode=form_post`) loses it; query-string redirects work.

## Display

A sandbox created with the `display` kit has a graphical session, for applications that open
windows (a headed browser, a GUI under test):

```sh
bento create claude . --kit display
bento display claude-myrepo      # opens it in your browser, and prints its address
```

- The session starts with the sandbox, before its workload, at 1280x800. Applications find it
  through `WAYLAND_DISPLAY`; X11 applications through `DISPLAY` (Xwayland). `XDG_SESSION_TYPE` is
  `wayland`.
- The kit installs the compositor (labwc), Xwayland and a font with `apt-get` or `apk` when the
  sandbox is created. A kit of your own that asks for `display@1` needs `labwc` in its image (and
  Xwayland, for X11 applications), or the `display` kit beside it.
- smolvm serves the screen on a loopback port of your machine, a new one at each start, with
  keyboard and pointer. `bento display NAME --no-open` only prints the address; a VNC client can
  use the same port. Over SSH, forward the port.
- The port has no password: any program on your machine that reaches it sees and controls the
  session. Another sandbox can't, unless you gave it access to your machine's loopback.
- A display alone shares no clipboard: add `--kit clipboard` for
  [that](#browser-and-clipboard), which the sandbox's own commands use.
- It is drawn in software and needs no GPU.

## SSH agent

```sh
# inside the sandbox ($SSH_AUTH_SOCK is /run/ssh-agent.sock)
# lists your keys
ssh-add -l
# with gpg.format=ssh
git commit -S -m "signed"
# fails: the sandbox can't change your agent
ssh-add -D
```

Sandboxes of the built-in agents can use your SSH agent. Git over SSH and commit signing work, and
your keys never enter the sandbox. Only listing keys and signing get through; adding, removing or
locking keys fails.

- The agent is `SSH_AUTH_SOCK` when you run `bento`, or the socket in `ssh.agentSocketPath`. With
  none, or with `ssh.agentForwardingEnabled` set to `false`, the sandbox is created without one,
  silently.
- A [host service](#host-services) owns the agent socket, so the agent answers whenever the sandbox
  runs, attached or not, across stop and start (a unit uses launchd's session socket on macOS; on
  Linux, that of the last `bento` that wrote the unit). The socket is `0600` in a private directory
  of yours.
- Each connection re-reads settings. `bento settings set ssh.agentForwardingEnabled false` refuses new
  connections at once; open ones stay. A changed `ssh.agentSocketPath` applies to new connections.
- Kits request the agent with `ssh-agent@1` (phase, `sign` namespaces, `authenticate` hosts). See
  [SSH agent grant](kits.md#ssh-agent-grant). The grant is fixed at create.
- Forks use the parent's grant while the parent is served.

Limits: a socket path of 104 bytes or more (a very long home directory) disables units.

## Host services

On macOS (launchd) and Linux (`systemd --user`), a unit per sandbox owns the sockets for the browser,
clipboard and SSH agent, so they work whenever the sandbox runs, attached or not. The unit runs
`bento _serve KIND NAME` for each connection. Each connection re-reads settings, so a new `bento`
binary or `PATH` is picked up when a command rewrites the unit.

- Without a usable service manager (a container, CI without a user session), a socket is served only
  while `bento run` or `bento exec` is attached. The first attached session serves it.
- Units are written at create. After a reboot, `create`, `start`, `run` or `exec` load them again.
  `bento rm`, `prune`, `reset` and `env rm` remove a sandbox's units and sockets.
- macOS units live in `~/Library/Application Support/smolbento/launchd`, Linux units in
  `~/.config/systemd/user`. They exist only for sandboxes with the bridge or an agent grant.
- The socket directory must be private and yours (0700), checked at create and at start (macOS:
  `~/Library/Application Support/smolbento/sock`; Linux: `$XDG_RUNTIME_DIR/smolbento`; attached-only
  serving: `/tmp/sbt-<uid>`), or the bridge is skipped with a warning.
- Units of a sandbox deleted with `bento smolvm machine delete` are removed by the next `create`,
  `start`, `run`, `exec`, `rm` or `prune` (never by `ls`). `prune --dry-run` lists them (`Would
  remove NAME (leftover host services)`), `prune` removes them without asking, and `diagnose`
  reports them.

## Docker inside a sandbox

Every sandbox runs its own Docker engine, so agents can `docker build` and `docker compose up`
without touching your host's Docker. Its data is on two disks of the sandbox's own, which survive restarts and `bento recreate` and are
deleted with the sandbox. A sandbox with them can't be forked:
`bento settings set docker.keepOnRecreate false` puts Docker's data on the sandbox's main disk in
sandboxes created afterwards.

To skip Docker (smaller images, faster first pull), run `bento settings set docker.enabled false`
before creating sandboxes; agents then use the plain image variants.

The engine comes from the shipped `docker` kit. Docker-enabled images get it automatically; add it
to another image that has Docker with `--kit docker`. How the engine starts, and when a start fails,
is in [Kits](kits.md#kits).

## Files and ownership

Workspaces are mounted at the same absolute path as on your machine, so paths in errors and logs
match. In the sandbox, smolvm shows the workspace as owned by `agent`, and files the agent creates
appear on your machine owned by you. On macOS, the virtiofs mount also makes them private to you, so
files are mode 600 and directories mode 700.

## Add a folder

```sh
bento mount my-sandbox ~/data                 # at the same path inside
bento mount my-sandbox ~/data:/opt/data:ro    # at another path, read-only
bento umount my-sandbox ~/data:/opt/data      # HOST[:TARGET], as mounted
```

`bento mount` adds a host folder to a sandbox without a restart, starting it if it's stopped. Each
later start mounts it again before anything runs, and fails if the folder is gone or now leads
elsewhere: put it back, or `bento umount` it, which works on a stopped sandbox too. `bento umount`
takes the folder away at once, open files included.

A folder can be added once read-write and once read-only. The same goes for a folder inside or around
an added one. Folders given at create stay for the sandbox's life.

## Ports

```sh
# picks a free host port; works while running
bento port publish claude-myrepo 3000
bento port publish claude-myrepo 8080:80
bento port ls claude-myrepo
bento port unpublish claude-myrepo 8080:80
# sandbox port 80, from every host port it's published on
bento port unpublish claude-myrepo 80
```

`bento ports SANDBOX --publish/--unpublish` still works; sbx 0.55 deprecated it for `port`.
On a running sandbox, unpublishing a port that isn't published is an error.

A port published without a host port (`--publish 3000`, `-p 3000` at create, or a port a kit
declares) gets a new free host port at each start: the one it had may have been taken while the
sandbox was stopped. `bento port ls` and `bento ls` show the current one. A port given as `HOST:PORT`
keeps its host port. One that another program already uses is refused.

Ports bind `127.0.0.1` and `[::1]`. UDP ports change only while the sandbox is stopped, so a change
that includes one doesn't start it.

## Copy files

```sh
bento cp ./notes.md claude-myrepo:/tmp/notes.md
bento cp claude-myrepo:/home/agent/.bash_history ./history
# follow a symlink on your side
bento cp -L ./linked-file claude-myrepo:/tmp/f
```

One side must be `SANDBOX:/absolute/path`; sandbox-to-sandbox copies aren't supported. A file
copied to an existing directory goes inside it, under its own name; into one that doesn't exist, the
copy is refused. Files keep their permissions both ways. A directory
copies in like `cp -r`, with symlinks copied as the files they point to. A directory copies out as
`docker cp` places it: as the destination when that doesn't exist, else into it under its own name,
with symlinks kept as links. It never merges into a directory that's already there.

## List

```sh
bento ls
# or --format json|yaml
bento ls --json
# names only
bento ls -q
```

```
SANDBOX         AGENT    STATUS      PORTS                 WORKSPACE             CREATED
claude-myrepo   claude   ● running   127.0.0.1:18080->80   /Users/me/code/myrepo 2h
shell-scratch   shell    ○ stopped                         -                     1d
```

WORKSPACE lists every workspace. `--json` has them as `workspaces`, and every host mount as
`mounts` (`host:sandbox-path[:ro]`), as sbx 0.55 does.

`bento` with no arguments also lists sandboxes. `bento inspect NAME` shows one sandbox's agent, kits,
state, image, workspace, host mounts, secrets, ports and sessions (`--json` or `--format
json|yaml`).

## Recreate a sandbox

```sh
# delete it and create it again with the same options
bento recreate claude-myrepo
# and add a kit
bento recreate claude-myrepo --kit ./my-kit
# and without a capability its kits ask for
bento recreate claude-myrepo --reject-capability volume@1
```

Use it to pick up a newer kit, or a setting that's fixed at create. It loads the kits first, then
deletes the sandbox and runs the `create` or `run` that made it again, in the same folder.

- **Kept:** your folders on this computer, [kit volumes](kits.md#kit-volumes), Docker's images, containers and build cache, the options
  (and the capabilities rejected with `--reject-capability`), kits added with `kit add`, the sandbox's own
  secrets and network rules, its ID, and the Git name and email its kits gave it.
- **Lost:** everything else in the sandbox: installed packages, sign-ins, chat
  history. Ports and folders added after it was created aren't added again.
- It asks first; `-f` skips that, and is needed without a terminal.
- It refuses a `--clone` sandbox (its work would be lost), a fork or a sandbox with forks, and one
  made from an environment file or by bento 0.50 or older.
- If creating fails after the delete, the error has the command to run to try again.

The options are kept with the sandbox as you typed them, `-e KEY=VALUE` values included. Use a
[secret](network-and-secrets.md#secrets) for a value that must not be stored, or `-e KEY`, which is
read from your environment each time.

## Stop, start and remove

```sh
# keeps the disk
bento stop claude-myrepo
bento start claude-myrepo
# asks first, and refuses a running sandbox; -f to skip both; --all for every sandbox
bento rm claude-myrepo
# remove all stopped sandboxes, and leftover host services
bento prune
# stopped sandboxes created more than 24h ago
bento prune --dry-run --filter until=24h
# remove every sandbox
bento reset -f
```

Commands that delete things ask for confirmation, and without a terminal refuse to run unless you
pass `-f`. `rm --all` and `prune` leave sandboxes of another bento setup sharing the same
`smolvm.home` (another config or data directory) and the kit builder; naming one removes it.
