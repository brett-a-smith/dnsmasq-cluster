# Two-node clustering

This opt-in implementation runs inside dnsmasq, in C. It does not use an
external coordinator or require Python. It supports two Linux nodes,
DHCPv4, and live A/AAAA updates (including DHCP hostnames).

Build and run the tests:

```sh
make COPTS=-DHAVE_CLUSTER
make test-cluster
```

The tests use temporary files and loopback sockets. They do not change system
configuration or require root. `test-cluster-core` tests independent durable
peer states, including deliberately lost acknowledgments. `test-cluster-dhcp`
links the real DHCP packet handlers and tests OFFER/ACK, opposite allocation
order, retries, rejection, renewal and partition exhaustion.
`test-cluster-daemon` starts real dnsmasq processes on temporary DNS ports and
tests configuration, live DNS, recovery, restarts and promotion.

## Configuration

Keep node identity and file paths in a local bootstrap configuration. Put the
shared DNS/DHCP settings in the file named by `cluster-config`. The primary's
copy is authoritative; edits to the secondary's copy are discarded.
The shared file is a single file, not a configuration directory or include
tree. Referenced external files are not transferred. Listener bindings,
credentials, process identity and local files remain node-local.

For example, the primary bootstrap file can contain:

```ini
user=dnsmasq
no-hosts
no-resolv
interface=eth0
cluster-role=primary
cluster-listen=10.10.10.1:1069
cluster-peer=10.10.10.2:1069
cluster-state=/var/lib/dnsmasq-cluster/state
cluster-config=/var/lib/dnsmasq-cluster/shared.conf
cluster-dns-file=/var/lib/dnsmasq-cluster/records
cluster-secret=REPLACE_WITH_THE_SAME_64_CHARACTER_RANDOM_TOKEN_ON_BOTH_NODES
```

On the secondary, change `cluster-role` to `secondary` and exchange the
`cluster-listen` and `cluster-peer` addresses. Paths refer to each node's own
filesystem. The token must be exactly 64 characters. The example placeholder
must be replaced. For example, generate a token with:

```sh
od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
```

An example primary `shared.conf`:

```ini
dhcp-range=192.0.2.10,192.0.2.99,255.255.255.0,1h
dhcp-option=option:router,192.0.2.1
server=192.0.2.53
local=/example/
domain=example
```

Use absolute paths. The state directory, bootstrap file and shared configuration
must be writable by the dnsmasq runtime user: the daemon persists state, copies
configuration and removes overrides after dropping privileges. Keep the
directory private (0700) and the bootstrap file, which contains the control
token, private (0600). A newly created state file is 0600. Atomic replacement
preserves existing configuration-file permissions and ownership.

The control protocol checks the configured peer IPv4 address, opposite role,
and shared token. **It does not provide TLS or encrypt the token or service
configuration.** Use a private, protected control link (for example a VPN),
and restrict the listener with a firewall. It is not an Internet management API.

The secondary must contact the primary on its first startup. Subsequently it
can restart during a partition using its durable last accepted state. A new
primary does not allocate DHCP addresses until the initial peer synchronization
succeeds, unless explicitly overridden. Existing primary DHCP leases are
imported before the first split.

## DHCP behavior

Each allocation is reserved durably on the issuing node before it is sent to
the peer. The peer persists and accepts the reservation before returning an
acknowledgment. Offers and final leases both take this path. A negative reply
fences DHCP allocation rather than being treated as a network partition.
An unreachable peer invokes partition behavior. DNS records remain writable
while disconnected.

The primary scans each range from low to high; the secondary scans from high
to low. New allocations follow this order rather than a client's requested
address. Retransmissions reuse the existing offer. Existing leases retain
their addresses; offers never shorten a committed lease. Renewals are handled
by the address's owning node. An address is not reassigned to the same client
elsewhere in the same scope while its committed lease remains active.

For each scope, the nodes agree on the sorted list of unused addresses. The
primary owns the lower half and the secondary the upper half. If the count
is odd, the primary gets the extra address. Active leases, offers and declined
addresses are excluded. Accepted allocations trigger an updated ownership
agreement before the final reply whenever communication permits. Background
synchronization also updates the split as leases expire.

Ownership is maintained while connected as well. When an unused address changes
halves, the donor relinquishes it durably before the recipient can use it.
Allocated client addresses are not moved. This step is necessary because a
lost acknowledgment cannot tell the sender whether the recipient committed.
A partition uses the last completed ownership agreement, minus all known
reservations. An interrupted handoff can temporarily withhold an uncertain
address until reconnection; neither node borrows the other half when exhausted.
This conservatism prevents duplicate allocation under ambiguous delivery.

Expired leases become reusable according to the stored ownership. RELEASE is
replicated; DECLINE is replicated as a quarantine for the normal decline
backoff. Offer holds expire after 120 seconds if no lease is committed.

State is saved with an atomic replacement, file fsync and directory fsync.
Do not delete state or restore an old state backup on a node serving a live
scope: ownership and uncertain reservations must survive process restarts.
A malformed state file or persistence failure prevents DHCP allocation.
A file lock prevents concurrent users of the same state file.

## Live DNS records

Either node can edit its own `cluster-dns-file`. Use one address and one name
per line, with no inline comments or duplicate names:

```text
192.0.2.20 printer.example
2001:db8::20 storage.example
```

The file is checked once per second. Additions, changes and deletions are
persisted and pushed to the peer, and both DNS caches are updated live.
DHCP hostnames follow the same replication path when leases are committed.
A name currently holds one A or AAAA address; arbitrary RRsets and RFC 2136
DNS UPDATE are not implemented.

Conflicting names use a persisted hybrid timestamp and a deterministic role
tie-breaker. Keep node clocks synchronized: wall-clock ordering across a
partition depends on their accuracy. Deletions retain tombstones, preventing
old records from being resurrected by a reconnect. The last locally processed
source-file content is persisted separately, so restarting a node does not
replay an unchanged old file over a newer peer update.

## Shared configuration changes and restarts

The primary checks its shared configuration file once per second and copies
changes to the secondary. The secondary does not publish configuration changes
back to the primary. DNS record and lease changes do not restart dnsmasq.

General configuration changes are persisted and cause exit status 75 on both
nodes. Run dnsmasq under a service manager configured to restart it, for
example:

```ini
[Service]
Type=simple
ExecStart=/usr/local/sbin/dnsmasq --keep-in-foreground --conf-file=/var/lib/dnsmasq-cluster/node.conf
Restart=on-failure
RestartSec=1
```

This is a service example, not an installed unit. Configuration is validated
again on restart. An invalid shared file is rejected rather than partially
applied. Changing scope boundaries requires draining the scopes and rebuilding
the peer state deliberately; live resizing of scopes containing leases is not
supported. Configuration files are synchronized, not arbitrary system files.

## split-brain-override

Add this standalone entry to the local bootstrap configuration:

```ini
split-brain-override
```

On a **primary**, it bypasses peer reservation checks and takes ownership of
all address space, retaining known leases and reservations. When the secondary
rejoins, it adopts the primary's configuration and authoritative lease state
before resuming normal allocation. Successful synchronization removes the
bootstrap entry and consumes the override in durable state. An unchanged flag
cannot reactivate a consumed override after a restart. DNS conflicts still use
their normal timestamp rules.

On a **secondary**, it requires an already synchronized durable configuration.
It promotes the node to primary, writes the known configuration, changes its
bootstrap role to primary, removes its peer entry and override entry, and runs
as a standalone primary. The promotion survives restart. To add a secondary
later, configure a new `cluster-peer` on this primary and join a secondary to it.
The former primary is not contacted automatically after promotion.

**Prevent the other node from serving DHCP before enabling an override.**
Neither peer can discover addresses the other has issued while unreachable.
An override intentionally removes the normal ownership protection and can
otherwise produce conflicting live leases. In particular, fence the former
primary before promoting a secondary.

## Current limits

- Two nodes, Linux, DHCPv4; no BOOTP, DHCPv6 or router advertisements in cluster mode.
- Dynamic IPv4 ranges; at most 4096 addresses in total, across nonoverlapping scopes.
- At most 1024 DNS names including retained tombstones.
- Shared configuration and local DNS source files each smaller than 32 KiB.
- Fixed scopes while active; process-level configuration uses service-manager restarts.
- A protected control network is required; no built-in transport encryption.

This is a new opt-in implementation. Test it on an isolated network before
using it for production DHCP service.
