# Changelog

What changed in each release, for operators and callers. The compatibility
rules behind "Breaking" are in [docs/en/VERSIONING.md](docs/en/VERSIONING.md).

## 0.11.0 (unreleased)

Upgrade from 0.10 with a rolling upgrade (`opendsecops upgrade`); running
sandboxes are kept. To move the cluster to the fleet service afterwards, see
docs/OPERATIONS.md §6.4.

### Licensing
- The server and tools are now under the **GNU AGPL-3.0**, with a
  commercial license available; the client parts stay **Apache-2.0**: the
  Python SDK, the Go client (`pkg/`), and the API definitions and generated
  code (`proto/`, `gen/`). Programs that only use OpenDsec through them are
  not bound by the AGPL. See NOTICE.
- Contributions need a signed Contributor License Agreement (CLA.md).

### Security
- Go 1.27.3 → 1.27.4 (`go.mod`), for GO-2026-6859: an HTTP/1 server whose
  handler reads a `MaxBytesReader` body while setting response headers can
  crash on a header race. OpenDsec's own code does not use `MaxBytesReader`,
  so the exposure is small; build releases with 1.27.4.
- `github.com/klauspost/compress` 1.19.1 → 1.20.2, for GO-2026-6865: a
  zstd frame with two blocks could panic the decoder. Image import unpacks
  zstd layers from registries a caller names, so a crafted image could crash
  the node agent doing the import.
- Go 1.27.2 → 1.27.3 (`go.mod`), for GO-2026-6809: crypto/x509 distrusts
  compromised intermediate certificates. OpenDsec's own TLS uses its
  cluster CA, so the exposure was small.
- `golang.org/x/net` 0.58.0 → 0.60.0. This fixes five HTTP/2 vulnerabilities
  that every gRPC server could reach: GO-2026-6603, -6610, -6611, -6612 and
  -6617 (memory exhaustion, CPU exhaustion, a server crash, a flow-control
  error, malformed headers accepted). Upgrade clusters running earlier 0.11
  builds too.

- **Device nodes in images no longer reach host devices from container
  sandboxes.** Importing an image, or copying a layer into the node's cache,
  now drops every device node except overlay's whiteout, and the sandbox's
  rootfs and writable disk are mounted `nodev`, which also covers layers
  already in the store. An image that relied on a device node outside `/dev`
  no longer gets it. Upgrade every edge running the container backend.
- **A project named `..` could list other projects' images.** New project
  names follow the same rule as image names (letters, digits, `.`, `_`, `-`,
  starting with a letter or digit, at most 64 characters), and listing images
  refuses a project path with `.` or `..`.

### Breaking
- **Callers can no longer name private or reserved addresses in
  `network_rules`** (`10.0.0.0/8`, `192.168.0.0/16`, `169.254.169.254`,
  ..., or a network overlapping them such as `0.0.0.0/0`): the call is
  `forbidden`. A sandbox's traffic leaves as its node, so such a rule
  reached the cluster's private network and the cloud's metadata service.
  Put the addresses in a rule set (`network.rule_sets`) for callers to
  name, or list the projects whose callers may write them in
  `network.private_rule_projects` (`["root"]` restores the old behaviour).
  Running sandboxes keep their rules. docs/NETWORK.md §4.
- The Python SDK's distribution is now `opendsec-sdk` (wheel
  `opendsec_sdk-<version>-py3-none-any.whl`; `pip install opendsec-sdk`);
  the module is still `opendsec`. The PyPI name `opendsec` belongs to an
  unrelated project. Uninstall an older `opendsec` wheel of ours first.
- **`opendsecctl exec <id> <command> ...`**: everything after the command
  name now goes to the command, each argument as given (quoted for the
  sandbox's shell, as `docker exec` takes them): `exec <id> python3 -c
  'print(6*7)'` works. A single argument is still a shell command line
  (`exec <id> 'cd /tmp && ls'`). Scripts that quoted arguments twice for
  the old joining must drop the inner quotes. Flags for opendsecctl itself
  must come before the command name, as in `exec -session s <id> <command>`.
- **Stricter config validation**: `edge_template.zone` must be `onprem` or
  `cloud`. Any other value used to pass, and then placement never used those
  edges.
- **Placeholder admin token**: IAM refuses to start with the example
  configs' placeholder (`change-me`).
- **Go module path**: now `github.com/kernflux/opendsec`. This matters only
  to code importing `pkg/client`.

### Changed behaviour
- **Container sandboxes: io_uring is refused** (`EPERM`), as in Docker's
  default profile: programs fall back to ordinary I/O. Command output of a
  container sandbox now counts against its disk (`disk_mb`).
- **E2B gateway: internet by default, as on E2B** (SPEC §37.11). Sandboxes
  made through the gateway get the rule `"*": true` unless the caller turns
  it off (`allow_internet_access=False`, `deny_out` of all traffic),
  whatever the cluster's `network.default_rules`. Before, they followed the
  cluster default, so on a cluster that denies by default E2B code lost the
  internet it expects.
- **`deploy/quickstart.sh` sets up an E2B gateway** (port 7400, project
  `root/demo`, template `base`) and writes `E2B_API_URL`, `E2B_SANDBOX_URL`
  and `E2B_API_KEY` into `demo.env`. The demo caller may also publish images
  in `root/demo` (`layer.publish`: `pack_diff`, snapshots).
- **NFS 4.2 for the image store** (README, docs/OPERATIONS.md): 4.1 cannot
  find the holes of sparse files, so a memory snapshot moving to another
  node was read in full (141 s against 62 s in our test).
  `opendsecctl image store-check` says so.
- **Core scheduling**: every sandbox gets its own core-scheduling cookie
  where the kernel supports it (`core_sched`, default auto).
- **Placement**: edges are ranked by what their hosts actually use (CPU and
  memory, above `placement.usage_floor`), not only by what is allocated.
  An edge can also refuse new sandboxes under CPU pressure: the edge setting
  `cpu_pressure_limit`, off by default.
- **Guest kernel**: the release ships the `6.1.167-opendsec.2` build (with
  EROFS) at the same path, `vm/vmlinux-6.1.167-opendsec`. New microVMs boot
  it; running ones keep theirs.
- **Keepalive**: gRPC servers ping idle connections every 20 s, so quiet
  streams survive a load balancer's idle timeout (at least 30 s).
  Clients (internal connections, the Go client, the Python SDK) ping every
  10 s, so a peer that disappears without closing the connection (network
  partition, host down, a hung edge) fails its calls within about 15 s
  instead of at their deadlines; creations on a hung edge then move to
  another edge.
- **Certificates**: every apiserver certificate carries
  `api.opendsec.internal`, which clients verify when given several
  apiservers.

### Added
- Getting started for developers on an existing cluster
  (docs/en/GETTING_STARTED.md), apart from deployment; complete SDK
  examples: `execute_code.py`, `memory_fork.py` (process memory inherited
  and isolated across a fork), `task_pause.py`.
- Rollouts (Python SDK `client.rollouts`, `python -m opendsec rollout`): a
  batch of inputs, each in a fresh sandbox, with a concurrency limit,
  waiting out capacity and quota within a time budget, per-input results
  (status, exit code, output tails, a result file), progress, JSON Lines
  export, cancel, rerun of what failed, and cleanup by run id (the run id
  is every sandbox's task_id). Command or episode (multi-step) mode.
  Pausing a run (`run.pause()`/`resume()`: no dispatch, execution time
  leaves out the pause), `start_from(source)`: every input continues from
  a running microVM's memory at one instant (a snapshot image the run
  owns), and a journal (`--output`) written as inputs finish, so a dead
  client's results are kept and `rerun` runs only the rest.
- Python SDK: `client.sandbox(args)` (a sandbox for an `async with` block,
  stopped at its end; an hour's `ttl_max` by default); `Sandbox.exec(argv)`
  (no shell: arguments reach the program as they are); the process API
  (`start_process`, `connect_process`, `signal_process`, ...);
  `DSecError.code`, `.retryable`, `.next_steps`.
- Clusters for untrusted users (SPEC §43): per-project TTL caps and image
  limits with expiry (`admission.projects`), `network.blocked_ports`,
  `admission.trusted_proxies`, `e2b.home_projects`, `WhoAmI` returns the
  project; `ImportImage` (`opendsecctl image pull`,
  `client.import_image`); declarative builds (`Template`) and E2B's
  `Template.build` through the gateway; `OPENDSEC_TLS=1`.
- **E2B gateway** (`opendsec-e2b`, SPEC §37): E2B's SDKs run their
  sandboxes on OpenDsec unchanged (`E2B_API_URL`, `E2B_SANDBOX_URL`,
  `E2B_API_KEY` = an OpenDsec token). Configured by the cluster config's
  `e2b` section; fleet role `e2b=<index>`, unit `opendsec-e2b@`. Checked
  with E2B's Python (sync and async) and JS SDKs.
- **E2B fork and snapshots** (SPEC §37.10): `sandbox.fork()`,
  `create_snapshot()`, `list_snapshots()`, `delete_snapshot()` and
  `Sandbox.create(snapshot_id)` through the gateway, on `ForkSandbox` and
  `CreateSnapshot`; a snapshot is an image in the gateway's project.
- **Usage accounting** (SPEC §41): per project and UTC day, sandboxes
  started, sandbox-, CPU core-, memory GB- and GPU-hours, from IAM's quota
  leases (replicated, kept 400 days). `GetUsage` (project.admin),
  `opendsecctl usage [-daily] [-csv]`, SDK `get_usage`. Counted from the
  upgrade of all IAM replicas.
- **`ext.Env.AuditDir`, `AuditName` and `ext.SetupWith`** (SPEC §40): an
  extension learns where the apiserver keeps its audit log (the enterprise
  edition's audit export reads it).
- **Extension point `ext.Directory`** (SPEC §39): extensions create IAM
  principals and set their grants through the apiserver (the enterprise
  edition's SSO provisions its users with it).
- **Offline installs** (`deploy/offline/`, SPEC §38): `build-bundle.sh`
  makes one archive with the release, a local package repository, base
  images and the Python SDK's wheels; `install.sh` installs a single node
  from it with no internet access, and `OPENDSEC_DEBS` plus
  `opendsecops release-add` do the same for a cluster.
- **Images as files**: `opendsecctl image import` takes an OCI layout
  (directory or tar) or a `docker save` tar; `opendsecctl image save` writes
  a registry's image as an OCI tar.
- **quickstart** takes a packaged release (`--release DIR`) and works on
  machines without a default route.
- **E2B autoPause, network options and refresh** (SPEC §37.11):
  `lifecycle={"on_timeout": "pause"}`, `allow_internet_access`,
  `network.allow_out`/`deny_out`, `update_network()` and the refresh
  keepalive through the gateway.
- **`SandboxSpec.ttl_paused_s`**: a sandbox reaching its lifetime or idle
  timeout is paused instead of stopped, and kept paused that long.
- **Creating from a memory snapshot image** without resources takes the
  snapshot's VM shape (vCPUs, memory, disk) instead of failing on a size
  mismatch.
- **Process API** (SPEC §37): `StartProcess`, `ConnectProcess`,
  `ListProcesses`, `SendProcessInput`, `CloseProcessStdin`, `SignalProcess`,
  `ResizeProcess`: commands as processes of their own, by pid or tag, with
  stdin, signals and a PTY; a stream ending leaves the process running.
  Also `MakeDir`, `Move`, and `SetSandboxTimeout` (end a sandbox N seconds
  from now).
- **Sandbox ports** (`ConnectPort`, SPEC §37.8): a TCP connection to a port
  of a sandbox's loopback, as a stream through apiserver and edge. The E2B
  gateway serves sandboxes' other ports with it (HTTP, streamed responses,
  WebSocket), so E2B's code interpreter can reach its server; templates can
  carry a start command and a ready port.
- **E2B code interpreter template** (`deploy/e2b/build-code-interpreter.py`,
  SPEC §37.8): a memory snapshot of a microVM running E2B's code-interpreter
  server with a Python kernel; E2B's `e2b_code_interpreter` SDK passes its
  acceptance check.
- **Private registries** for `opendsecctl image import` (SPEC §35): the
  credentials `docker login` saved, or `-username` with `-password-stdin`;
  token services, identity tokens and plain Basic auth.
- **zstd-compressed image layers** (`tar+zstd`), alone or mixed with gzip
  ones in one image.
- **Extension points** (`ext`, SPEC §34): authenticators that
  resolve tokens IAM does not issue (SSO), and audit sinks. A cluster
  config's `"extensions"` section configures them; the open-source build
  has none and refuses to start when that section names one.
- **Fleet service and node agents** (SPEC §28): releases, configuration
  generations, staged rollouts with automatic rollback, adding machines
  (`opendsecctl fleet ...`). The IAM gains a key-value area for this; its
  backup format becomes `opendsec-iam-backup/2`, and the older formats still
  restore.
- **EROFS image disks for microVMs** (`erofs_images`): built once in the
  image store, copied to each node. Needs `mkfs.erofs` on the edges.
- **Network rules limited to ports and protocols**.
- **Retries for fork and bulk creation**: `ForkSandbox` and
  `CreateSandboxes` take a `request_id`; a retry with `retry` set returns
  the sandboxes the first attempt made and creates only the rest. The SDK
  now retries both when the stream breaks (an edge or apiserver restart)
  instead of failing.
- **Containers run on node-local copies of their image layers**
  (`layer_cache`, on by default): each layer is copied from the image store
  on its first use on a node. Running containers no longer stall while the
  store (an NFS NAS) is unreachable; the first sandbox of an image on a
  node takes the copy's time. Unused copies are removed after 6 hours.
- **Service level objectives** (docs/SLO.md): what the cluster promises,
  Prometheus recording rules and burn-rate alerts (group `opendsec-slo`),
  and a soak test for callers (`sdk/python/examples/soak.py`,
  `soak_report.py`).
- **Command output limits and per-session users**: `run_shell(user=...)`,
  `opendsecctl exec -user`.
- **`opendsecctl image store-check`**: checks a file system before the image
  store moves onto it. Opaque directories are stored as whiteouts, so NFS
  (which has no `trusted.*` xattrs) works.
- **Docker Hub names**: `docker.io/...` and `name:tag@digest` references.
- **Deployment**: `deploy/quickstart.sh` (one machine); `opendsecops`
  handles `local` nodes; `deploy/node/install.sh` installs the packages the
  edge needs; the node settings now survive a reboot.
- **CLI**:
  - `opendsecctl` accepts several apiservers (`addr,addr`);
  - `-deadline` sets a deadline (`image import` has none by default);
  - `-help` no longer shows `$OPENDSEC_TOKEN`.
- **Licenses**: releases carry `licenses/` (Go modules, Firecracker, the
  guest kernel's GPL texts and its corresponding source); see NOTICE.
- **microvm `cold_boot_dirty_tracking`** (default `true`): `false` runs
  cold-booted VMs without a KVM dirty page log, which keeps guest memory on
  the host's huge pages (memory-bound guests 9–67% faster), at the cost of
  a full first pause and full snapshots for those VMs (about 0.6 s per GB of
  VM memory, mostly with the VM frozen). VMs restored from a snapshot keep
  the log. Full snapshots now have their zero blocks punched out before
  they go to the image store.

### Fixed
- **MicroVMs: the edge followed links in a VM's jail** when merging pause
  snapshots, copying disks and memory into snapshots, and trimming memory
  files, as root. The jail is writable by the VM's process, so a VMM that
  was broken into could have had the edge write to, or copy, files of the
  node. Files of a jail are now opened without following links and must
  be regular files. (Hardening: it takes a Firecracker escape first.)
- A numeric `init_user`'s home under `/tmp` is no longer made through a
  link another user of the sandbox put at its name.
- **A container sandbox could fill its node's disk through
  `/.opendsec/run`** (the agents' sockets and command output records): it
  was a directory of the host, outside the sandbox's disk. It is now on
  the sandbox's own disk, within its size. Sandboxes made before keep the
  old layout until they end.
- **A sandbox could grow a log on its node without bound**, outside its
  disk: a container's `init.log` (its init's stderr), a microVM's
  `console.log` (the guest's serial console). The edge also read the whole
  file when reporting a failed start. Logs are now cut back at 4 MB, and
  only their first and last bytes are read.
- **A sandbox could exhaust its edge through the DNS proxy**: queries were
  answered without bound (a goroutine and an upstream socket each), and
  resolved addresses were kept until its rules changed. Each sandbox now
  has at most 64 queries in progress, 16 TCP connections and 65536
  resolved addresses, and gets `SERVFAIL` beyond.
- **Sandbox networking: two sandboxes of an edge could get the same veth
  name** (a 32-bit hash of the lease): the second failed to start, and its
  cleanup removed the first one's link. Veths are now named by their slot.
- **Container sandboxes: `pack_diff` and snapshots followed symbolic links
  in the sandbox's writable disk** as the edge, which runs as root on the
  host: the sandbox's root can write that disk. The edge now opens the
  layer without following any link and checks it is a directory of the
  sandbox's own disk. MicroVM sandboxes were not affected.
- **`RegisterImage` took any layer id**: knowing the id of a layer in
  another project's image was enough to publish an image holding it, and
  read it. A layer some image holds now needs `layer.use` on one of those
  images' projects (or to be in the target project already), as `compose`
  asks of its parts.
- **A project's admins could act with rights they were never given**,
  through a principal of their project that was granted `project.admin`
  elsewhere: they issue its tokens. Such grants are now refused
  (`invalid`): whoever manages a principal must administer every project
  it administers (docs/IAM.md §3). Grants made before are kept: review
  `project.admin` grants to principals of other projects.
- **A sandbox paused at its lifetime (`ttl_paused_s`) was stopped** when
  the pause took longer than the reaper's one-second sweep, as a microVM's
  does: the next sweep saw it past `ttl_max_s` and queued a stop that ran
  right after the pause. E2B sandboxes with `on_timeout: pause` always hit
  this, as their timeout is their lifetime.
- **A sandbox resumed from an automatic pause was paused again while in
  use**, once the time its pause was to be kept had passed. It now runs on
  its idle timeout alone (SPEC §37.11); `Sandbox.pause_deadline` marks it.
- **A sandbox moving to another edge could lose its quota reservation for
  a moment**: a reconcile of the new edge working from a report made
  before the sandbox arrived released the lease (it was re-adopted at the
  next reconcile; meanwhile the project could go over its quota). A lease
  rebound to another edge now counts as new there.
- **E2B gateway: a sandbox paused with `pause()` and resumed had a 30-day
  timeout** (or the admission cap): keeping the pause raised its idle
  timeout too. `SetSandboxTimeout` on a paused sandbox no longer raises the
  idle timeout, and `connect()` gives a sandbox it resumes the timeout
  asked for. Sandboxes paused by an earlier build keep the long idle
  timeout until `connect()` or `set_timeout()`.
- microVM snapshots (fork, snapshot images, pause): firecracker writes the
  memory file from inside the VM's cgroup, whose page cache was charged on
  top of the guest's memory; a guest using most of its memory got
  firecracker OOM-killed mid-snapshot (seen on kernel 7.0). The group gets
  the VM's memory size more while the snapshot is written, then the files
  are flushed and dropped from the cache and the limit is put back.
- Containers: the agents' GOMAXPROCS was the host's CPU count when a
  sandbox set no CPUs (384 on our hosts): ~80 threads, and in a small
  sandbox on a host with transparent huge pages the next thread failed
  (ENOMEM) and the sandbox never started. Now 4 then, at most 16.
- Containers: a creation no longer waits forever for an agent that accepts
  its stream but never sends its first heartbeat (bounded by the start
  timeout); the agent is given chronus's path instead of finding it through
  /proc/self/exe; an init that crashes reports the crash's first lines.
- Image quotas: an image made from an image of its own project (a
  pack_diff, snapshot or compose of it) now also counts that image's size.
  Before, an import overwritten by a pack_diff of itself (as Template
  builds do) counted only the diff, while its layers stayed in the store.
- Edge: a runtime call cut by its sandbox pausing or moving (microVMs close
  their agent connection) failed with an unclassified error; it is now
  `unavailable`, which the SDK retries (commands by request id, so a
  command is not run twice). The SDK's retries wait while a sandbox's
  `hold` is cleared, so a paused rollout is not resumed by them.
- Python SDK: `write_file` now rides out a restarting node like the other
  calls (whole-file writes; appends are not retried, which could write
  twice).
- **A sandbox's lifecycle during failures.** A sandbox found lost during a
  pause or resume is now stopped after that operation and stays FAILED; the
  liveness probe skips a sandbox in an operation, so one being paused is no
  longer taken for lost. Ending a move no longer leaks the sandbox on the old
  edge when the caller stops waiting.
- **Balloons left inflated.** After an edge restart, or in a sandbox restored
  from a snapshot of a squeezed microVM, the edge did not know about an
  inflated balloon and never deflated it.
- **E2B gateway:** a sandbox port such as `49983abc` or `70000` is refused.
- **Recent E2B SDKs refused OpenDsec tokens** before sending a request:
  E2B's Python SDK 2.25 to 2.45 accept only keys of the form `e2b_` and
  hex, failing with `Invalid API key format`. The E2B gateway now also
  takes the token hex-encoded behind `e2b_`
  (`e2b_$(printf %s "$OPENDSEC_TOKEN" | od -An -tx1 -v | tr -d ' \n')`), and
  the quickstart's `demo.env` sets `E2B_API_KEY` that way. Plain tokens
  still work with SDKs that do not check.
- **No microVM could start on a node with a long host name**: a microVM's
  vsock and API sockets sit under the edge's state directory, which holds
  the edge's name (the host name, on a quickstart node). With a cloud
  machine's name such as `iv-yey8f4xjb46dqxo1uo1e` their paths passed the
  108 bytes a unix socket address allows, connecting failed with `invalid
  argument`, and every microVM failed with `aether did not listen within
  30s`. The edge now reaches such a socket through its directory's file
  descriptor; full VMs' QEMU binds its QMP socket by a relative path.
- **`deploy/quickstart.sh` installed stale binaries**: it built only when
  `bin/opendsecctl` was missing, so a rerun after `git pull` installed the
  binaries of the earlier run. It now always builds (Go rebuilds only what
  changed). Packaging needs Go anyway, so binaries left in `bin/` never
  spared it; and a packaging failure is no longer reported as the guest
  kernel failing to download.
- **`deploy/quickstart.sh` warns when the sandbox state has no reflink**
  (ext4, say): forking a microVM then copies its memory, about 1 s instead
  of 0.1 s on XFS.
- **`deploy/quickstart.sh --uninstall` unmounted a disk mounted for the
  state** (at `/var/lib/opendsec`, say): it lazily unmounted every mount
  with `opendsec` in its path, then removed the directory under it, so the
  disk's contents survived and showed up again when it was remounted; a
  later quickstart then failed with `project "root/demo" exists`. It now
  keeps the file systems in fstab and empties them; an image store that is
  a mount (shared storage) is left as it is.
- **Files and command output over 4 MB failed through the apiserver**: the
  apiserver, the edge and the internal clients kept gRPC's 4 MB message
  limit, so `write_file` and `read_file` of a larger file, and `run_shell`
  of a command printing more than 4 MB, failed (the Python SDK reported
  `quota_exceeded`). Messages now go up to 80 MB each way, as the agents in
  the sandbox already allowed; the Python SDK and the Go client accept as
  much, and the SDK reports a message over the limit as `invalid`.
- **MicroVMs could not resume on Ubuntu 24.04's current kernel** (6.8.0-1xx):
  after `cgroup.kill`, that kernel kills every process later cloned into the
  cgroup, and a paused microVM resumes into its own. Killing a cgroup's
  processes now freezes it and signals them one by one.
- **`not_found: unknown edge` during control-plane restarts**: a watcher that
  had just started left edges of the edge template out of its snapshots
  until they registered again (10 s), and calls to their sandboxes failed
  with an error callers do not retry. A watcher now starts with the edges
  its peers know, and apiservers keep routing to an edge missing from a
  snapshot for 2 minutes. During the upgrade to this version the old
  behaviour can still show (earlier watchers do not answer their peers):
  in our test, 7 of about 4,000 calls in the minute the control plane
  restarted.
- **`opendsecops restart`, `status` and `monitor` skipped the E2B gateway**
  (role `e2b`): a config pushed with `push-config` never reached it.
- **`opendsecctl sandbox create -count N`** prints the sandboxes' ids, as
  `sandbox fork` does. **`opendsecctl help`** (and `-h`, `--help`) prints
  the usage. **`image import /missing/file.tar`** says the file is missing
  instead of trying it as a Docker Hub image.
- **`deploy/quickstart.sh`** checks for `make` and the Go version before
  building; `--uninstall` also removes the empty `opendsec` cgroup.
- **`deploy/offline/build-bundle.sh`** checks for pip, make and Go before
  spending ten minutes downloading; the bundle carries E2B's SDK wheels, and
  the closing hints work without internet.
- **`deploy/e2b/build-code-interpreter.py`** asks for internet access, so it
  works on clusters that deny it by default.
- **Kubernetes manifests**: the apiserver ran as an unprivileged user and
  could not write the image store; it runs as root with only `DAC_OVERRIDE`
  and `FOWNER`, as its systemd unit, and reports ready on `/readyz`.
- **Alert `OpenDsecEdgeDiskLow`** fired on every edge with less than 200 GB
  free, whatever its size; it fires under 10% of the edge's disk now.
- **Fleet rollouts after adding roles to several nodes** (SPEC §37.7): the
  rollout waited for every node's new, not yet deployed units to be ready,
  and those waited for the rollout. Nodes now record the roles they were
  last applied with (`deployed_roles`), and only those count when other
  nodes' health is checked. Add roles with `fleet node sync`, one node at
  a time.
- **Orphan sandboxes** (SPEC §36): an edge finishing a creation whose
  caller gave up and placed it on another edge now drops it, instead of
  leaving a sandbox nobody knew of until its idle TTL; and an edge returning
  a lease that moved to another edge no longer frees that sandbox's quota.
- **Ending a large task no longer stalls the cluster.** Edges used to return
  each ended sandbox's quota lease to IAM separately, one Raft commit each,
  retrying timed-out calls whose commits were already queued. Stopping 1.15
  million sandboxes stalled new creations for about 45 s and left leases
  held until the reconcile, about 2 min later. Edges now batch the returns
  through the new IAM call `ReleaseLeases`, up to 1000 leases per Raft
  commit: the same stop returns every lease in about 2.3 s, and creations
  meanwhile wait at most 1.4 s (SPEC §31). While the IAM leader still runs
  an older release, edges return leases one by one, and they try batches
  again every minute, so the order of a rolling upgrade does not matter.
- **An edge no longer takes an OS thread per sandbox.** Waiting on each
  sandbox's process (container init, Firecracker, QEMU, the netns holder)
  blocked a thread in `waitid`; at 5781 containers an edge had 5817 threads,
  and the Go runtime ends a program past 10000. The waits now go through
  pidfds in the runtime's poller: 38 threads at 5000 containers (SPEC §32).
- **Network policy changes no longer list the whole nftables table.** Each
  sandbox's setup and removal listed every set of the edge's table under a
  lock. At 5000 sandboxes, adding one now takes 2.8 ms instead of 60 ms, and
  cleaning up 4900 takes 7 s instead of 2 min.
- **Forks occasionally failed with `no_capacity`** (5 of 219,000 in a 48-hour
  soak): the node's snapshot cache cleanup could remove a microVM snapshot
  in the moment between its arrival in the cache and its record reaching
  the image store. Young snapshots are now left alone. When every edge
  refuses a creation, the error now carries the last edge's reason instead
  of "no edge can host", and the apiserver logs each refusal.
- **Log growth on the root disk** (about 1.8 GB a day under load):
  - `deploy/node/install.sh` turns off networkd-dispatcher when it has no
    scripts (it ran networkctl for every sandbox link and flooded syslog),
    and keeps per-sandbox kernel and networkd messages out of
    /var/log/syslog and kern.log (they stay in the size-capped journal).
    Run it again on existing nodes.
  - The audit log keeps its newest `audit_keep` files (default 8) instead
    of every file.
- **Nodes sharing a hostname fought over the image store** (NFSv4): a
  client without an id identifies itself by hostname, so the NFS server took
  two cloned nodes for one client and dropped one node's state each time the
  other connected, hundreds of times a minute under load.
  `deploy/node/install.sh` now gives the NFS client the machine id
  (`nfs4_unique_id`); existing mounts pick it up only when mounted afresh,
  e.g. after a reboot. Overlay's per-mount `xino` message is also kept out
  of syslog.
- **Fleet**: retiring an edge that still has sandboxes is refused; a stored
  release cannot be overwritten.
- **Image import**: an import no longer stops after 5 minutes on large
  layers.

## 0.10.0

- **Rename**: the project is now OpenDsec (formerly DSec). This changes the
  protocol package (`opendsec.v1`), binaries, paths, environment variables,
  metrics and alert names.
- **Breaking**: 0.9 SDKs cannot reach 0.10 clusters. IAM restores backups
  taken before the rename (`dsec-iam-backup/1`).
