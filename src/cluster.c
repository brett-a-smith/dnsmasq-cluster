/* Native peer replication for dnsmasq. GPL-2.0-or-later.
 *
 * Ownership is durable even while connected. A transfer first revokes the
 * donor, then grants the recipient; an ambiguous reply can strand capacity,
 * but can never create two owners. Reservations are written before RPC.
 * No network operation is performed with the state mutex held.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifdef HAVE_CLUSTER
#include "cluster.h"
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

#define MAGIC 0x444d4331U
#define WIRE_LIMIT (4U * 1024U * 1024U)
#define GET 1
#define INSTALL 2
#define RESERVE 3
#define DNS 4
#define ACK 5
#define NACK 6

struct codec { unsigned char *p, *end; int ok; };
static void bytes(struct codec *c, void *p, size_t n, int read)
{
  if (!c->ok || n > (size_t)(c->end - c->p)) { c->ok = 0; return; }
  if (read) memcpy(p, c->p, n); else memcpy(c->p, p, n);
  c->p += n;
}
static void number(struct codec *c, uint64_t *v, int read)
{
  unsigned char b[8];
  int i;
  if (!read) for (i = 0; i < 8; i++) b[i] = (unsigned char)(*v >> (56 - 8*i));
  bytes(c, b, 8, read);
  if (read && c->ok) for (*v = 0, i = 0; i < 8; i++) *v = (*v << 8) | b[i];
}
static void integer(struct codec *c, unsigned int *v, int read)
{
  uint64_t n = *v;
  number(c, &n, read);
  if (read) { if (n > UINT_MAX) c->ok = 0; else *v = (unsigned int)n; }
}
static void string(struct codec *c, char *s, size_t cap, int read)
{
  uint64_t n = read ? 0 : strlen(s);
  number(c, &n, read);
  if (!c->ok || n >= cap) { c->ok = 0; return; }
  bytes(c, s, (size_t)n, read);
  if (read && c->ok) { if (memchr(s, 0, (size_t)n)) c->ok = 0; s[n] = 0; }
}
static void lease_codec(struct codec *c, struct cluster_lease *l, int read)
{
  unsigned int ip = l->ip;
  integer(c, &ip, read); l->ip = ip;
  ip = l->scope; integer(c, &ip, read); l->scope = ip;
  number(c, &l->serial, read); number(c, &l->expires, read);
  integer(c, &l->owner, read); integer(c, &l->kind, read);
  integer(c, &l->client_len, read); integer(c, &l->hwtype, read); integer(c, &l->hwlen, read);
  if (l->client_len > sizeof(l->client) || l->hwlen > sizeof(l->hw) ||
      l->owner > 2 || l->kind > CLUSTER_DECLINED || l->hwtype > 255) c->ok = 0;
  if (!c->ok) return;
  bytes(c, l->client, l->client_len, read); bytes(c, l->hw, l->hwlen, read);
  string(c, l->name, sizeof(l->name), read);
}
static void dns_codec(struct codec *c, struct cluster_dns *d, int read)
{
  string(c, d->name, sizeof(d->name), read);
  string(c, d->address, sizeof(d->address), read);
  number(c, &d->serial, read); number(c, &d->expires, read); integer(c, &d->writer, read); integer(c, &d->deleted, read);
  if (d->writer < 1 || d->writer > 2 || d->deleted > 1) c->ok = 0;
}
static size_t encode(struct cluster_state *s, unsigned char *buf, size_t cap, int read)
{
  unsigned int i;
  struct codec c = { buf, buf + cap, 1 };
  number(&c, &s->clock, read); integer(&c, &s->ready, read);
  integer(&c, &s->override, read); integer(&c, &s->promoted, read); integer(&c, &s->override_seen, read);
  string(&c, s->config, sizeof(s->config), read);
  string(&c, s->source, sizeof(s->source), read);
  integer(&c, &s->count, read); integer(&c, &s->dns_count, read);
  if (s->count > CLUSTER_MAX_ADDRS || s->dns_count > CLUSTER_MAX_DNS || s->ready > 1) return 0;
  for (i = 0; i < s->count && c.ok; i++)
    {
      lease_codec(&c, &s->leases[i], read);
      if (i && s->leases[i-1].ip >= s->leases[i].ip) c.ok = 0;
    }
  for (i = 0; i < s->dns_count && c.ok; i++) dns_codec(&c, &s->dns[i], read);
  return c.ok && (!read || c.p == c.end) ? (size_t)(c.p - buf) : 0;
}
static int transfer(int fd, void *buffer, size_t len, int writing)
{
  unsigned char *p = buffer;
  while (len)
    {
      ssize_t n = writing ? send(fd, p, len, MSG_NOSIGNAL) : recv(fd, p, len, 0);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return 0;
      p += n; len -= (size_t)n;
    }
  return 1;
}
static int file_io(int fd, void *buffer, size_t len, int writing)
{
  unsigned char *p = buffer;
  while (len)
    {
      ssize_t n = writing ? write(fd, p, len) : read(fd, p, len);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return 0;
      p += n; len -= (size_t)n;
    }
  return 1;
}
/* Caller holds lock. A failed durable write permanently fences this process. */
static int save(struct cluster_node *n)
{
  unsigned char *buf = malloc(WIRE_LIMIT);
  char *tmp = NULL, *dir = NULL, *slash;
  uint32_t hdr[3];
  size_t len;
  int fd = -1, dfd = -1, ok = 0;
  if (!buf || !(len = encode(n->state, buf, WIRE_LIMIT, 0))) goto done;
  tmp = malloc(strlen(n->path) + 16); dir = strdup(n->path);
  if (!tmp || !dir) goto done;
  sprintf(tmp, "%s.tmp.XXXXXX", n->path);
  if ((fd = mkstemp(tmp)) < 0) goto done;
  hdr[0] = htonl(MAGIC); hdr[1] = htonl((uint32_t)len); hdr[2] = htonl(n->role);
  if (!file_io(fd, hdr, sizeof(hdr), 1) || !file_io(fd, buf, len, 1) || fsync(fd)) goto done;
  if (close(fd)) { fd = -1; goto done; } fd = -1;
  if (rename(tmp, n->path)) goto done;
  slash = strrchr(dir, '/');
  if (slash) { if (slash == dir) slash[1] = 0; else *slash = 0; }
  else strcpy(dir, ".");
  if ((dfd = open(dir, O_RDONLY | O_DIRECTORY)) < 0 || fsync(dfd)) goto done;
  ok = 1; n->changed++;
 done:
  if (fd >= 0) close(fd);
  if (dfd >= 0) close(dfd);
  if (tmp) unlink(tmp);
  free(tmp); free(dir); free(buf);
  if (!ok) n->failed = 1;
  return ok;
}
static int load(struct cluster_node *n)
{
  int fd = open(n->path, O_RDONLY | O_NOFOLLOW);
  uint32_t hdr[3];
  unsigned char *buf;
  size_t len;
  int ok;
  if (fd < 0) return errno == ENOENT;
  if (!file_io(fd, hdr, sizeof(hdr), 0) || ntohl(hdr[0]) != MAGIC ||
      !(len = ntohl(hdr[1])) || len > WIRE_LIMIT || !(buf = malloc(len)))
    { close(fd); return 0; }
  ok = file_io(fd, buf, len, 0) && encode(n->state, buf, len, 1);
  { unsigned char extra; if (read(fd, &extra, 1) != 0) ok = 0; }
  if (ntohl(hdr[2]) != n->role && !(n->state->promoted && n->role == CLUSTER_SECONDARY)) ok = 0;
  free(buf); close(fd); return ok;
}
static struct cluster_lease *find(struct cluster_state *s, uint32_t ip)
{
  unsigned int lo = 0, hi = s->count;
  while (lo < hi) { unsigned int m = lo + (hi-lo)/2; if (s->leases[m].ip < ip) lo = m+1; else hi = m; }
  return lo < s->count && s->leases[lo].ip == ip ? &s->leases[lo] : NULL;
}
static int active(const struct cluster_lease *l, uint64_t now)
{
  return (l->kind == CLUSTER_OFFER || l->kind == CLUSTER_LEASE || l->kind == CLUSTER_DECLINED) &&
    (!l->expires || l->expires > now);
}
static uint64_t serial(struct cluster_state *s, uint64_t now)
{
  struct timespec ts;
  uint64_t base = now * 1000000ULL;
  if (clock_gettime(CLOCK_REALTIME, &ts) == 0) base += (uint64_t)ts.tv_nsec / 1000;
  s->clock = s->clock >= base ? s->clock + 1 : base;
  return s->clock;
}
static int same_client(const struct cluster_lease *a, const struct cluster_lease *b)
{
  return a->client_len && a->client_len == b->client_len && !memcmp(a->client, b->client, a->client_len);
}
static int dns_merge(struct cluster_state *s, const struct cluster_dns *d)
{
  unsigned int i;
  for (i = 0; i < s->dns_count; i++) if (!strcmp(s->dns[i].name, d->name)) break;
  if (i == s->dns_count)
    { if (i == CLUSTER_MAX_DNS) return 0; s->dns_count++; memset(&s->dns[i], 0, sizeof(s->dns[i])); }
  if (d->serial > s->dns[i].serial || (d->serial == s->dns[i].serial && d->writer > s->dns[i].writer)) s->dns[i] = *d;
  if (d->serial > s->clock) s->clock = d->serial;
  return 1;
}
static int merge(struct cluster_state *s, const struct cluster_state *peer, uint64_t now)
{
  unsigned int i;
  if (s->count != peer->count) return 0;
  for (i = 0; i < s->count; i++)
    {
      struct cluster_lease *a = &s->leases[i];
      const struct cluster_lease *b = &peer->leases[i];
      unsigned int owner = a->owner;
      if (a->ip != b->ip || a->scope != b->scope) return 0;
      /* Ownership fencing should make conflicting active leases impossible.
         Refuse convergence rather than silently discarding a live client. */
      if (active(a, now) && active(b, now) && !same_client(a, b)) return 0;
      if (b->serial > a->serial) { *a = *b; a->owner = owner; }
      if (!a->owner && active(a, now)) a->owner = b->owner;
    }
  for (i = 0; i < peer->dns_count; i++) if (!dns_merge(s, &peer->dns[i])) return 0;
  if (peer->clock > s->clock) s->clock = peer->clock;
  return 1;
}
static int endpoint(const char *text, struct sockaddr_in *a)
{
  char ip[INET_ADDRSTRLEN]; const char *colon;
  unsigned long port;
  char *end;
  if (strlen(text) >= sizeof(ip) + 7 || !(colon = strrchr(text, ':')) ||
      (size_t)(colon-text) >= sizeof(ip)) return 0;
  memcpy(ip, text, colon-text); ip[colon-text] = 0;
  port = strtoul(colon+1, &end, 10);
  memset(a, 0, sizeof(*a)); a->sin_family = AF_INET; a->sin_port = htons((uint16_t)port);
  return *colon && !*end && port > 0 && port <= 65535 && inet_pton(AF_INET, ip, &a->sin_addr) == 1;
}
static void deadline(int fd)
{
  struct timeval tv = { 1, 0 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}
int cluster_endpoint_valid(const char *text)
{
  struct sockaddr_in a;
  return endpoint(text, &a) && a.sin_addr.s_addr != INADDR_ANY && a.sin_addr.s_addr != INADDR_BROADCAST;
}
static int send_message(int fd, struct cluster_node *n, unsigned int type, struct cluster_state *s)
{
  uint32_t header[5];
  unsigned char *buf = NULL;
  size_t len = 0;
  int ok;
  if (s && (!(buf = malloc(WIRE_LIMIT)) || !(len = encode(s, buf, WIRE_LIMIT, 0)))) { free(buf); return 0; }
  header[0] = htonl(MAGIC); header[1] = htonl(1); header[2] = htonl(type);
  header[3] = htonl(n->role); header[4] = htonl((uint32_t)len);
  ok = transfer(fd, header, sizeof(header), 1) && transfer(fd, n->secret, 64, 1) &&
    (!len || transfer(fd, buf, len, 1));
  free(buf); return ok;
}
static int receive_message(int fd, struct cluster_node *n, unsigned int *type, struct cluster_state **out)
{
  uint32_t header[5];
  char secret[64];
  unsigned char *buf = NULL;
  size_t len;
  int ok = 0;
  *out = NULL;
  if (!transfer(fd, header, sizeof(header), 0) || !transfer(fd, secret, sizeof(secret), 0) ||
      ntohl(header[0]) != MAGIC || ntohl(header[1]) != 1 || ntohl(header[3]) != 3-n->role ||
      memcmp(secret, n->secret, 64) || (len = ntohl(header[4])) > WIRE_LIMIT) return 0;
  *type = ntohl(header[2]);
  if (!len) return 1;
  if (!(buf = malloc(len)) || !(*out = calloc(1, sizeof(**out)))) goto done;
  ok = transfer(fd, buf, len, 0) && encode(*out, buf, len, 1);
 done:
  free(buf); if (ok != 1) { free(*out); *out = NULL; } return ok;
}
static int rpc(struct cluster_node *n, unsigned int type, struct cluster_state *in, struct cluster_state **out)
{
  struct pollfd p;
  unsigned int response;
  int fd, err = 0, flags, ok = 0;
  socklen_t elen = sizeof(err);
  *out = NULL;
#ifdef CLUSTER_TEST
  pthread_mutex_lock(&n->lock); err = n->disconnected; pthread_mutex_unlock(&n->lock);
  if (err) return 0;
#endif
  if (!n->peer.sin_port) return 0;
  if ((fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) return 0;
  /* Bind the configured local address so peer source checks are reliable
     on multihomed hosts. The port remains ephemeral. */
  { struct sockaddr_in local = n->listen; local.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&local, sizeof(local))) goto done; }
  flags = fcntl(fd, F_GETFL); fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  if (connect(fd, (struct sockaddr *)&n->peer, sizeof(n->peer)) < 0 && errno != EINPROGRESS) goto done;
  p.fd = fd; p.events = POLLOUT;
  if (poll(&p, 1, 1000) <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) || err) goto done;
  fcntl(fd, F_SETFL, flags); deadline(fd);
  ok = send_message(fd, n, type, in) && receive_message(fd, n, &response, out) && (response == ACK || response == NACK);
  if (ok && response == NACK) ok = -1;
 done:
  close(fd); if (ok != 1) { free(*out); *out = NULL; } return ok;
}
int cluster_owns(struct cluster_node *n, uint32_t ip)
{
  struct cluster_lease *l;
  int ok;
  pthread_mutex_lock(&n->lock); l = find(n->state, ip);
  ok = n->state->ready && !n->failed && l && l->owner == n->role;
  pthread_mutex_unlock(&n->lock); return ok;
}
struct cluster_state *cluster_copy(struct cluster_node *n)
{
  struct cluster_state *s = malloc(sizeof(*s));
  if (!s) return NULL;
  pthread_mutex_lock(&n->lock); *s = *n->state; pthread_mutex_unlock(&n->lock); return s;
}
static int accept_reservation(struct cluster_node *n, struct cluster_state *s, uint64_t now)
{
  struct cluster_lease *a, *b;
  if (!s || s->count != 1 || n->state->override || !n->state->ready || n->failed) return 0;
  b = &s->leases[0]; a = find(n->state, b->ip);
  if (!a || a->owner != 3-n->role || b->owner != a->owner || b->scope != a->scope || !b->client_len || !b->serial ||
      (active(a, now) && !same_client(a, b)) || b->serial < a->serial) return 0;
  *a = *b;
  if (s->clock > n->state->clock) n->state->clock = s->clock;
  { unsigned int i; for (i = 0; i < s->dns_count; i++) if (!dns_merge(n->state, &s->dns[i])) return 0; }
  return save(n);
}
static int install(struct cluster_node *n, struct cluster_state *s, uint64_t now)
{
  unsigned int i;
  struct cluster_state *next;
  int ok = 0;
  if (!s || n->role != CLUSTER_SECONDARY || n->failed || !(next = malloc(sizeof(*next)))) return 0;
  *next = *s;
  if (!s->override && n->state->count == next->count)
    {
      if (!merge(next, n->state, now)) goto done;
      for (i = 0; i < next->count; i++)
        if (active(&n->state->leases[i], now) && next->leases[i].owner != n->state->leases[i].owner) goto done;
    }
  else if (!s->override && n->state->count) goto done;
  /* DNS updates converge even in a DNS-only cluster or during an override.
     The primary is authoritative for configuration, not for DNS timestamps. */
  for (i = 0; i < n->state->dns_count; i++)
    if (!dns_merge(next, &n->state->dns[i])) goto done;
  memcpy(next->source, n->state->source, sizeof(next->source));
  next->promoted = n->state->promoted;
  next->override_seen = n->state->override_seen;
  next->ready = 1; next->override = 0; *n->state = *next; ok = save(n);
 done:
  free(next); return ok;
}
static void *listener(void *arg)
{
  struct cluster_node *n = arg;
  for (;;)
    {
      struct pollfd p = { n->fd, POLLIN, 0 };
      struct sockaddr_in from;
      socklen_t flen = sizeof(from);
      unsigned int type = 0;
      struct cluster_state *s = NULL, *reply = NULL;
      int fd, ok = 0, stop;
      pthread_mutex_lock(&n->lock); stop = n->stopping; pthread_mutex_unlock(&n->lock);
      if (stop) break;
      if (poll(&p, 1, 100) <= 0) continue;
      if ((fd = accept(n->fd, (struct sockaddr *)&from, &flen)) < 0) continue;
      deadline(fd);
      if (from.sin_addr.s_addr == n->peer.sin_addr.s_addr && receive_message(fd, n, &type, &s))
        {
          pthread_mutex_lock(&n->lock);
          if (!n->failed)
            {
              uint64_t now = (uint64_t)time(NULL);
              if (type == GET) { reply = malloc(sizeof(*reply)); if (reply) { *reply = *n->state; ok = 1; } }
              else if (type == INSTALL) ok = install(n, s, now);
              else if (type == RESERVE) ok = accept_reservation(n, s, now);
              else if (type == DNS && s && s->dns_count == 1)
                ok = dns_merge(n->state, &s->dns[0]) && save(n);
            }
#ifdef CLUSTER_TEST
          if (ok && n->drop_ack_type == type)
            { n->drop_ack_type = 0; pthread_mutex_unlock(&n->lock); goto close_client; }
#endif
          pthread_mutex_unlock(&n->lock);
          /* A secondary's accepted allocation changes the remaining free
             list. Complete a new ownership agreement before its final ACK
             whenever communication still permits it. The peer listener is
             independent of the waiting DHCP request, avoiding RPC deadlock. */
          if (ok && type == RESERVE && n->role == CLUSTER_PRIMARY)
            cluster_sync(n, (uint64_t)time(NULL));
          send_message(fd, n, ok ? ACK : NACK, reply);
        }
#ifdef CLUSTER_TEST
    close_client:
#endif
      free(s); free(reply); close(fd);
    }
  return NULL;
}
int cluster_open(struct cluster_node *n, unsigned int role, const char *listen_addr,
                 const char *peer, const char *secret, const char *path)
{
  int one = 1;
  memset(n, 0, sizeof(*n)); n->fd = n->lockfd = -1;
  if (((role & 255) != 1 && (role & 255) != 2) || strlen(secret) != 64 || !endpoint(listen_addr, &n->listen) ||
      (*peer && !endpoint(peer, &n->peer)) || (n->listen.sin_addr.s_addr == n->peer.sin_addr.s_addr && n->listen.sin_port == n->peer.sin_port)) return 0;
  n->role = role & 255; memcpy(n->secret, secret, 64);
  pthread_mutex_init(&n->lock, NULL); pthread_mutex_init(&n->sync_lock, NULL);
  n->state = calloc(1, sizeof(*n->state)); n->path = strdup(path);
  if (!n->state || !n->path) goto bad;
  {
    char *lockpath = malloc(strlen(path)+6);
    if (!lockpath) goto bad;
    sprintf(lockpath, "%s.lock", path);
    n->lockfd = open(lockpath, O_CREAT | O_RDWR | O_NOFOLLOW, 0600);
    free(lockpath);
    if (n->lockfd < 0 || flock(n->lockfd, LOCK_EX | LOCK_NB)) goto bad;
    fcntl(n->lockfd, F_SETFD, FD_CLOEXEC);
  }
  if (!load(n) || (n->fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) goto bad;
  fcntl(n->fd, F_SETFD, FD_CLOEXEC);
  setsockopt(n->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (bind(n->fd, (struct sockaddr *)&n->listen, sizeof(n->listen)) || listen(n->fd, 8)) goto bad;
  if ((role & CLUSTER_OVERRIDE) && !n->state->override_seen)
    {
      unsigned int i;
      if (n->role == CLUSTER_SECONDARY)
        {
          if (!n->state->ready || !*n->state->config) goto bad;
          n->state->promoted = 1;
        }
      n->role = CLUSTER_PRIMARY;
      n->state->override = n->state->override_seen = 1;
      if (n->state->count) n->state->ready = 1;
      for (i = 0; i < n->state->count; i++) n->state->leases[i].owner = CLUSTER_PRIMARY;
      if (!save(n)) goto bad;
    }
  else if (!(role & CLUSTER_OVERRIDE) && n->state->override_seen)
    { n->state->override_seen = 0; if (!save(n)) goto bad; }
  if (n->state->promoted)
    {
      n->role = CLUSTER_PRIMARY;
      if ((role & 255) == CLUSTER_SECONDARY || !*peer) memset(&n->peer, 0, sizeof(n->peer));
    }
  return 1;
 bad:
  cluster_close(n); return 0;
}
int cluster_start(struct cluster_node *n)
{
  if (n->started) return 1;
  if (pthread_create(&n->thread, NULL, listener, n)) return 0;
  n->started = 1; return 1;
}
void cluster_close(struct cluster_node *n)
{
  if (n->started) { pthread_mutex_lock(&n->lock); n->stopping = 1; pthread_mutex_unlock(&n->lock); pthread_join(n->thread, NULL); }
  if (n->fd >= 0) close(n->fd);
  if (n->lockfd >= 0) close(n->lockfd);
  free(n->state); free(n->path); n->state = NULL; n->path = NULL; n->fd = -1; n->started = 0;
  pthread_mutex_destroy(&n->lock); pthread_mutex_destroy(&n->sync_lock);
}
int cluster_set_config(struct cluster_node *n, const char *config)
{
  int ok;
  if (n->role != CLUSTER_PRIMARY || strlen(config) >= CLUSTER_CONFIG_SIZE) return 0;
  pthread_mutex_lock(&n->lock);
  if (n->failed) ok = 0;
  else if (!strcmp(n->state->config, config)) ok = 1;
  else { strcpy(n->state->config, config); ok = save(n); }
  pthread_mutex_unlock(&n->lock); return ok;
}
static int lease_order(const void *a, const void *b)
{
  const struct cluster_lease *x = a, *y = b;
  return x->ip < y->ip ? -1 : x->ip > y->ip;
}
int cluster_add_range(struct cluster_node *n, uint32_t start, uint32_t end)
{
  uint32_t ip;
  unsigned int i;
  int ok = 0;
  pthread_mutex_lock(&n->lock);
  if ((n->state->ready && !n->state->override) || end < start || (uint64_t)end-start+1 > CLUSTER_MAX_ADDRS-n->state->count) goto done;
  for (i = 0; i < n->state->count; i++)
    if (n->state->leases[i].ip >= start && n->state->leases[i].ip <= end) goto done;
  for (ip = start;; ip++)
    {
      struct cluster_lease *l;
      l = &n->state->leases[n->state->count++]; l->ip = ip; l->scope = start;
      if (n->state->override) { l->owner = CLUSTER_PRIMARY; n->state->ready = 1; }
      if (ip == end) break;
    }
  /* Configuration parser sorts contexts separately; keep wire order canonical. */
  qsort(n->state->leases, n->state->count, sizeof(n->state->leases[0]), lease_order);
  ok = save(n);
 done:
  pthread_mutex_unlock(&n->lock); return ok;
}
int cluster_sync(struct cluster_node *n, uint64_t now)
{
  struct cluster_state *peer = NULL, *next = NULL, *reply = NULL;
  unsigned int i, free_count = 0, rank = 0;
  int ok = 0;
  if (n->role != CLUSTER_PRIMARY) return 0;
  pthread_mutex_lock(&n->sync_lock);
  if (rpc(n, GET, NULL, &peer) != 1 || !peer || !(next = cluster_copy(n))) goto done;
  pthread_mutex_lock(&n->lock);
  *next = *n->state;
  if (n->failed) goto unlocked;
  if (!next->override && next->count == peer->count)
    { if (!merge(next, peer, now)) goto unlocked; }
  else if (!next->override && peer->count) goto unlocked;
  for (i = 0; i < peer->dns_count; i++)
    if (!dns_merge(next, &peer->dns[i])) goto unlocked;
  for (i = 0; i < next->count; i++)
    {
      struct cluster_lease *l = &next->leases[i];
      if (!i || l->scope != next->leases[i-1].scope)
        {
          unsigned int j;
          rank = free_count = 0;
          for (j = i; j < next->count && next->leases[j].scope == l->scope; j++)
            if (!active(&next->leases[j], now)) free_count++;
        }
      if (!active(l, now)) l->owner = ++rank <= (free_count+1)/2 ? CLUSTER_PRIMARY : CLUSTER_SECONDARY;
      /* Revoke primary ownership BEFORE granting it to the secondary. */
      if (n->state->leases[i].owner == CLUSTER_PRIMARY && l->owner != CLUSTER_PRIMARY) n->state->leases[i].owner = 0;
    }
  next->ready = 1;
  /* Merge peer leases while keeping this node's conservative ownership. */
  if (!merge(n->state, next, now) || !save(n)) goto unlocked;
  pthread_mutex_unlock(&n->lock);
  if (rpc(n, INSTALL, next, &reply) != 1) goto done;
  pthread_mutex_lock(&n->lock);
  /* The secondary has durably revoked any addresses being granted to us.
     Preserve newer reservations received while the RPC was in flight. */
  for (i = 0; i < next->count; i++) n->state->leases[i].owner = next->leases[i].owner;
  n->state->ready = 1; n->state->override = 0; ok = save(n);
 unlocked:
  pthread_mutex_unlock(&n->lock);
 done:
  free(peer); free(next); free(reply); pthread_mutex_unlock(&n->sync_lock); return ok;
}
int cluster_fetch_config(struct cluster_node *n, char *config, size_t cap)
{
  struct cluster_state *s = NULL;
  int ok = rpc(n, GET, NULL, &s) == 1 && s && strlen(s->config) < cap;
  if (ok)
    {
      memcpy(config, s->config, strlen(s->config)+1);
      if (n->role == CLUSTER_SECONDARY)
        {
          pthread_mutex_lock(&n->lock);
          if (s->override) ok = install(n, s, (uint64_t)time(NULL));
          else
            { strcpy(n->state->config, s->config); ok = save(n); }
          pthread_mutex_unlock(&n->lock);
        }
    }
  free(s); return ok;
}
int cluster_available(struct cluster_node *n, uint32_t ip, uint64_t now)
{
  struct cluster_lease *l;
  int ok;
  pthread_mutex_lock(&n->lock); l = find(n->state, ip);
  ok = n->state->ready && !n->failed && l && l->owner == n->role && !active(l, now);
  pthread_mutex_unlock(&n->lock); return ok;
}
int cluster_reserve(struct cluster_node *n, const struct cluster_lease *request, uint64_t now)
{
  struct cluster_lease *l;
  struct cluster_state *msg = calloc(1, sizeof(*msg)), *reply = NULL;
  int ok = 0;
  pthread_mutex_lock(&n->sync_lock);
  if (!msg || !request->client_len || request->client_len > CLUSTER_CLIENT_SIZE || request->hwlen > 16 ||
      request->kind < CLUSTER_OFFER || request->kind > CLUSTER_DECLINED) goto done;
  pthread_mutex_lock(&n->lock); l = find(n->state, request->ip);
  if (!n->state->ready || n->failed || !l || l->owner != n->role || (active(l, now) && !same_client(l, request))) goto unlock;
  if (l->kind == CLUSTER_DECLINED && active(l, now)) goto unlock;
  if (request->kind == CLUSTER_OFFER || request->kind == CLUSTER_LEASE)
    {
      unsigned int i;
      for (i = 0; i < n->state->count; i++)
        {
          struct cluster_lease *other = &n->state->leases[i];
          if (other != l && other->scope == l->scope && other->kind == CLUSTER_LEASE &&
              active(other, now) && same_client(other, request)) goto unlock;
        }
    }
  msg->leases[0] = *request; msg->leases[0].owner = n->role;
  msg->leases[0].scope = l->scope;
  msg->leases[0].serial = serial(n->state, now); msg->clock = n->state->clock; msg->count = 1;
  /* An offer must never shorten a committed lease or release a reservation. */
  if (request->kind != CLUSTER_RELEASED && request->kind != CLUSTER_DECLINED &&
      same_client(l, request) && active(l, now) &&
      (l->kind == CLUSTER_LEASE || !l->expires || l->expires > request->expires))
    {
      msg->leases[0].kind = l->kind;
      if (!l->expires || (request->expires && l->expires > request->expires)) msg->leases[0].expires = l->expires;
      if (request->kind == CLUSTER_OFFER) memcpy(msg->leases[0].name, l->name, sizeof(l->name));
    }
  if (request->kind == CLUSTER_DECLINED && !*msg->leases[0].name)
    memcpy(msg->leases[0].name, l->name, sizeof(l->name));
  *l = msg->leases[0];
  if ((request->kind == CLUSTER_LEASE || request->kind == CLUSTER_RELEASED || request->kind == CLUSTER_DECLINED) && *l->name)
    {
      struct cluster_dns *d = &msg->dns[0];
      struct in_addr addr;
      addr.s_addr = htonl(request->ip);
      memcpy(d->name, l->name, sizeof(d->name));
      inet_ntop(AF_INET, &addr, d->address, sizeof(d->address));
      d->serial = msg->clock; d->writer = n->role; d->expires = request->expires;
      d->deleted = request->kind == CLUSTER_RELEASED || request->kind == CLUSTER_DECLINED;
      /* Releasing an old lease must not delete a name now pointing at a
         different client's address after a newer DNS update. */
      {
        unsigned int i;
        int publish = 1;
        if (d->deleted)
          for (i = 0; i < n->state->dns_count; i++)
            if (!strcmp(n->state->dns[i].name, d->name) && strcmp(n->state->dns[i].address, d->address)) publish = 0;
        if (publish)
          { msg->dns_count = 1; if (!dns_merge(n->state, d)) goto unlock; }
      }
    }
  ok = save(n);
 unlock:
  pthread_mutex_unlock(&n->lock);
  if (ok)
    {
      int bypass;
      pthread_mutex_lock(&n->lock); bypass = n->state->override; pthread_mutex_unlock(&n->lock);
      if (bypass) goto done;
      /* A lost ACK leaves the reservation on both nodes. Only the owner may
         continue in partition mode, so no rollback or unsafe reuse occurs. */
      int result = rpc(n, RESERVE, msg, &reply);
      pthread_mutex_lock(&n->lock);
      if (result == -1) n->failed = 1;
      ok = !n->failed; pthread_mutex_unlock(&n->lock);
    }
 done:
  free(msg); free(reply); pthread_mutex_unlock(&n->sync_lock);
  if (ok && n->role == CLUSTER_PRIMARY)
    {
      int bypass;
      pthread_mutex_lock(&n->lock); bypass = n->state->override; pthread_mutex_unlock(&n->lock);
      if (!bypass) cluster_sync(n, now);
      pthread_mutex_lock(&n->lock); ok = !n->failed; pthread_mutex_unlock(&n->lock);
    }
  return ok;
}
int cluster_release(struct cluster_node *n, uint32_t ip, const unsigned char *client, size_t len, uint64_t now)
{
  struct cluster_lease l;
  struct cluster_lease *p;
  int ok = 0;
  pthread_mutex_lock(&n->lock); p = find(n->state, ip);
  if (p && p->client_len == len && len && !memcmp(p->client, client, len)) { l = *p; ok = 1; }
  pthread_mutex_unlock(&n->lock);
  if (!ok) return 0;
  l.kind = CLUSTER_RELEASED; l.expires = now;
  /* Use the reservation path so releases are durable and replicated too. */
  return cluster_reserve(n, &l, now);
}
int cluster_seed_lease(struct cluster_node *n, const struct cluster_lease *lease, uint64_t now)
{
  struct cluster_lease *l;
  int ok = 0;
  pthread_mutex_lock(&n->lock); l = find(n->state, lease->ip);
  if ((!n->state->ready || n->state->override) && n->role == CLUSTER_PRIMARY && l)
    {
      uint32_t scope = l->scope;
      *l = *lease; l->scope = scope; l->owner = n->role; l->serial = serial(n->state, now);
      if (*l->name)
        {
          struct cluster_dns d;
          struct in_addr addr;
          memset(&d, 0, sizeof(d)); addr.s_addr = htonl(l->ip);
          strcpy(d.name, l->name); inet_ntop(AF_INET, &addr, d.address, sizeof(d.address));
          d.serial = l->serial; d.expires = l->expires; d.writer = n->role;
          if (!dns_merge(n->state, &d)) goto done;
        }
      ok = save(n);
    }
 done:
  pthread_mutex_unlock(&n->lock); return ok;
}
int cluster_set_source(struct cluster_node *n, const char *source)
{
  int ok;
  if (strlen(source) >= CLUSTER_CONFIG_SIZE) return 0;
  pthread_mutex_lock(&n->lock); strcpy(n->state->source, source); ok = save(n);
  pthread_mutex_unlock(&n->lock); return ok;
}
int cluster_dns_set(struct cluster_node *n, const char *name, const char *address, int deleted, uint64_t now)
{
  struct cluster_state *msg = calloc(1, sizeof(*msg)), *reply = NULL;
  struct cluster_dns *d;
  unsigned char addr[16];
  size_t i;
  int ok = 0;
  if (!msg || !*name || strlen(name) >= CLUSTER_NAME_SIZE || strlen(address) >= INET6_ADDRSTRLEN ||
      (!deleted && inet_pton(AF_INET, address, addr) != 1 && inet_pton(AF_INET6, address, addr) != 1)) goto done;
  for (i = 0; name[i]; i++) if (!((name[i] >= 'a' && name[i] <= 'z') ||
      (name[i] >= '0' && name[i] <= '9') || name[i] == '-' || name[i] == '.' || name[i] == '_')) goto done;
  pthread_mutex_lock(&n->lock);
  d = &msg->dns[0]; strcpy(d->name, name); strcpy(d->address, address);
  d->deleted = !!deleted; d->writer = n->role; d->serial = serial(n->state, now); msg->dns_count = 1;
  if (!n->failed) ok = dns_merge(n->state, d) && save(n);
  pthread_mutex_unlock(&n->lock);
  if (ok) rpc(n, DNS, msg, &reply);
 done:
  free(msg); free(reply); return ok;
}
int cluster_is_changed(struct cluster_node *n)
{
  int changed;
  pthread_mutex_lock(&n->lock); changed = n->changed != n->consumed; n->consumed = n->changed;
  pthread_mutex_unlock(&n->lock); return changed;
}

#endif /* HAVE_CLUSTER */
