/* Native socket tests of two independent durable peer states. */
#include "../src/cluster.h"
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>

static const char *key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static unsigned int now;
static char paths[2][512], addresses[2][64];
static void open_node(struct cluster_node *n, unsigned int role)
{
  assert(cluster_open(n, role, addresses[role-1], addresses[2-role], key, paths[role-1]));
  assert(cluster_start(n));
}
static unsigned int port(void)
{
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a;
  socklen_t len = sizeof(a);
  memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
  assert(getsockname(fd, (struct sockaddr *)&a, &len) == 0);
  close(fd); return ntohs(a.sin_port);
}
static struct cluster_lease request(unsigned int ip, unsigned char client, unsigned int kind)
{
  struct cluster_lease l;
  memset(&l, 0, sizeof(l)); l.ip = ip; l.client_len = 1; l.client[0] = client;
  l.kind = kind; l.expires = now + 3600; l.hwlen = 6; l.hwtype = 1; l.hw[5] = client;
  snprintf(l.name, sizeof(l.name), "client-%u.example", client);
  return l;
}
static void counts(struct cluster_node *n, unsigned int *primary, unsigned int *secondary)
{
  unsigned int i;
  struct cluster_state *s = cluster_copy(n);
  assert(s); *primary = *secondary = 0;
  for (i = 0; i < s->count; i++)
    if ((!s->leases[i].kind || s->leases[i].kind == CLUSTER_RELEASED) || s->leases[i].expires <= now)
      {
        if (s->leases[i].owner == 1) (*primary)++;
        if (s->leases[i].owner == 2) (*secondary)++;
      }
  free(s);
}
struct allocation { struct cluster_node *node; struct cluster_lease lease; int result; };
static void *allocate(void *arg)
{
  struct allocation *a = arg;
  a->result = cluster_reserve(a->node, &a->lease, now);
  return NULL;
}
static void no_overlap(struct cluster_node *a, struct cluster_node *b)
{
  struct cluster_state *x = cluster_copy(a), *y = cluster_copy(b);
  unsigned int i;
  assert(x && y && x->count == y->count);
  for (i = 0; i < x->count; i++)
    assert(!(x->leases[i].owner == 1 && y->leases[i].owner == 2));
  free(x); free(y);
}
int main(void)
{
  struct cluster_node a, b;
  struct cluster_state *s;
  struct cluster_lease l;
  char dir[] = "/tmp/dnsmasq-cluster-XXXXXX", config[CLUSTER_CONFIG_SIZE];
  unsigned int i, p, q, ap = port(), bp = port();
  const unsigned int base = 0xc000020a; /* 192.0.2.10 */
  assert(ap != bp && mkdtemp(dir)); now = (unsigned int)time(NULL);
  snprintf(paths[0], sizeof(paths[0]), "%s/primary", dir);
  snprintf(paths[1], sizeof(paths[1]), "%s/secondary", dir);
  snprintf(addresses[0], sizeof(addresses[0]), "127.0.0.1:%u", ap);
  snprintf(addresses[1], sizeof(addresses[1]), "127.0.0.1:%u", bp);
  open_node(&a, 1); open_node(&b, 2);
  assert(cluster_set_config(&a, "dhcp-range=192.0.2.10,192.0.2.19,1h\n"));
  assert(cluster_add_range(&a, base, base+9));
  assert(!cluster_available(&a, base, now)); /* no unsynchronised startup */
  assert(cluster_sync(&a, now));
  assert(cluster_fetch_config(&b, config, sizeof(config)));
  assert(!strcmp(config, "dhcp-range=192.0.2.10,192.0.2.19,1h\n"));
  counts(&a, &p, &q); assert(p == 5 && q == 5);
  assert(cluster_available(&a, base+4, now));
  assert(!cluster_available(&a, base+5, now));
  assert(cluster_available(&b, base+5, now));

  l = request(base, 1, CLUSTER_OFFER);
  assert(cluster_reserve(&a, &l, now));
  s = cluster_copy(&b); assert(s->leases[0].kind == CLUSTER_OFFER && s->leases[0].client[0] == 1); free(s);
  l.kind = CLUSTER_LEASE; assert(cluster_reserve(&a, &l, now));
  l = request(base+1, 1, CLUSTER_LEASE); assert(!cluster_reserve(&a, &l, now));
  s = cluster_copy(&b); assert(s->leases[0].kind == CLUSTER_LEASE && s->dns_count == 1); free(s);
  l = request(base, 2, CLUSTER_LEASE); assert(!cluster_reserve(&a, &l, now));
  assert(!cluster_reserve(&b, &l, now)); /* cannot allocate the peer's address */
  assert(cluster_sync(&a, now)); counts(&a, &p, &q); assert(p == 5 && q == 4); /* odd free count */

  /* Lost INSTALL acknowledgment: the donor has relinquished its rights,
     but the recipient must not grant itself anything on an uncertain ACK. */
  pthread_mutex_lock(&b.lock); b.drop_ack_type = 2; pthread_mutex_unlock(&b.lock);
  assert(!cluster_sync(&a, now)); no_overlap(&a, &b);
  assert(cluster_sync(&a, now)); no_overlap(&a, &b);

  /* A reservation persisted at the peer but with a lost ACK is not rolled
     back, nor made available to a different client. */
  pthread_mutex_lock(&b.lock); b.drop_ack_type = 3; pthread_mutex_unlock(&b.lock);
  l = request(base+1, 11, CLUSTER_OFFER);
  assert(cluster_reserve(&a, &l, now));
  s = cluster_copy(&b); assert(s->leases[1].client[0] == 11); free(s);
  l = request(base+1, 99, CLUSTER_OFFER); assert(!cluster_reserve(&a, &l, now));

  /* Simultaneous proposals for one free address: exactly one client wins. */
  {
    struct allocation x = { &a, request(base+2, 12, CLUSTER_OFFER), 0 };
    struct allocation y = { &a, request(base+2, 99, CLUSTER_OFFER), 0 };
    pthread_t tx, ty;
    assert(!pthread_create(&tx, NULL, allocate, &x));
    assert(!pthread_create(&ty, NULL, allocate, &y));
    assert(!pthread_join(tx, NULL) && !pthread_join(ty, NULL));
    assert(x.result + y.result == 1);
    /* Release the test hold so the partition scenario remains deterministic. */
    { unsigned char client = x.result ? 12 : 99;
      assert(cluster_release(&a, base+2, &client, 1, now)); }
  }

  /* Partition: remove one listener, preserving independent disk states. */
  cluster_close(&b);
  for (i = 1; i < 6; i++)
    { l = request(base+i, (unsigned char)(10+i), CLUSTER_LEASE); assert(cluster_reserve(&a, &l, now)); }
  l = request(base+6, 90, CLUSTER_LEASE); assert(!cluster_reserve(&a, &l, now));
  cluster_close(&a);
  open_node(&b, 2);
  for (i = 6; i < 10; i++)
    { l = request(base+i, (unsigned char)(20+i), CLUSTER_LEASE); assert(cluster_reserve(&b, &l, now)); }
  l = request(base+5, 91, CLUSTER_LEASE); assert(!cluster_reserve(&b, &l, now));
  assert(cluster_dns_set(&b, "conflict.example", "192.0.2.101", 0, now+1));
  cluster_close(&b);
  open_node(&a, 1);
  assert(cluster_dns_set(&a, "conflict.example", "192.0.2.102", 0, now+2));
  assert(cluster_dns_set(&a, "deleted.example", "192.0.2.103", 0, now+2));
  assert(cluster_dns_set(&a, "deleted.example", "", 1, now+3));
  open_node(&b, 2);
  assert(cluster_sync(&a, now));
  s = cluster_copy(&a);
  for (i = 0; i < 10; i++) assert(s->leases[i].kind == CLUSTER_LEASE);
  for (i = 0; i < s->dns_count; i++)
    {
      if (!strcmp(s->dns[i].name, "conflict.example")) assert(!strcmp(s->dns[i].address, "192.0.2.102"));
      if (!strcmp(s->dns[i].name, "deleted.example")) assert(s->dns[i].deleted);
    }
  free(s);
  /* Releases are replicated, and the newly free address can be reused. */
  { unsigned char client = 1; assert(cluster_release(&a, base, &client, 1, now)); }
  s = cluster_copy(&b); assert(s->leases[0].kind == CLUSTER_RELEASED); free(s);
  assert(cluster_sync(&a, now)); assert(cluster_available(&a, base, now));
  { unsigned char client = 29; assert(cluster_release(&b, base+9, &client, 1, now)); }
  assert(cluster_sync(&a, now));
  cluster_close(&a); cluster_close(&b);
  /* Primary override claims all free space; a rejoining secondary adopts
     its entire state, and successful synchronisation consumes the override. */
  assert(cluster_open(&a, CLUSTER_PRIMARY | CLUSTER_OVERRIDE, addresses[0], addresses[1], key, paths[0]));
  assert(cluster_start(&a));
  s = cluster_copy(&a); assert(s->override);
  for (i = 0; i < s->count; i++) assert(s->leases[i].owner == CLUSTER_PRIMARY);
  free(s);
  l = request(base+9, 88, CLUSTER_LEASE);
  assert(cluster_reserve(&a, &l, now)); /* includes formerly secondary space */
  assert(cluster_set_config(&a, "dhcp-range=192.0.2.10,192.0.2.19,1h\nlocal=/override.example/\n"));
  open_node(&b, 2); assert(cluster_sync(&a, now));
  s = cluster_copy(&a); assert(!s->override); free(s);
  s = cluster_copy(&b); assert(strstr(s->config, "override.example")); free(s);
  no_overlap(&a, &b); cluster_close(&a); cluster_close(&b);
  /* A still-present flag must not reactivate a consumed override on restart. */
  assert(cluster_open(&a, CLUSTER_PRIMARY | CLUSTER_OVERRIDE, addresses[0], addresses[1], key, paths[0]));
  s = cluster_copy(&a); assert(!s->override); free(s); cluster_close(&a);

  /* Secondary override promotes from its last accepted durable config and
     clears its peer. The promotion survives a process restart. */
  assert(cluster_open(&b, CLUSTER_SECONDARY | CLUSTER_OVERRIDE, addresses[1], addresses[0], key, paths[1]));
  assert(b.role == CLUSTER_PRIMARY && b.peer.sin_port == 0);
  s = cluster_copy(&b); assert(s->promoted && s->override && strstr(s->config, "override.example")); free(s);
  l = request(base, 89, CLUSTER_LEASE); assert(cluster_reserve(&b, &l, now));
  cluster_close(&b);
  assert(cluster_open(&b, CLUSTER_SECONDARY | CLUSTER_OVERRIDE, addresses[1], addresses[0], key, paths[1]));
  assert(b.role == CLUSTER_PRIMARY && b.peer.sin_port == 0); cluster_close(&b);

  /* Disk corruption must fail closed instead of silently resetting the pool. */
  { FILE *f = fopen(paths[0], "w"); assert(f); fputs("corrupt", f); fclose(f); }
  assert(!cluster_open(&a, 1, addresses[0], addresses[1], key, paths[0]));
  unlink(paths[0]); unlink(paths[1]);
  /* Split each scope separately, excluding imported leases and quarantines. */
  open_node(&a, 1); open_node(&b, 2);
  assert(cluster_set_config(&a, "local=/example/\n"));
  assert(cluster_add_range(&a, base+100, base+104));
  assert(cluster_add_range(&a, base, base+3));
  assert(!cluster_add_range(&a, base+2, base+5));
  l = request(base, 42, CLUSTER_LEASE);
  assert(cluster_seed_lease(&a, &l, now));
  assert(cluster_sync(&a, now));
  assert(cluster_available(&a, base+2, now));
  assert(cluster_available(&b, base+3, now));
  assert(cluster_available(&a, base+102, now));
  assert(cluster_available(&b, base+103, now));
  s = cluster_copy(&b); assert(s->leases[0].client[0] == 42 && s->leases[0].scope == base); free(s);
  l = request(base, 42, CLUSTER_OFFER); l.expires = now+10;
  assert(cluster_reserve(&a, &l, now));
  s = cluster_copy(&b); assert(s->leases[0].kind == CLUSTER_LEASE && s->leases[0].expires == now+3600); free(s);
  l = request(base+1, 43, CLUSTER_OFFER); assert(cluster_reserve(&a, &l, now));
  l.kind = CLUSTER_DECLINED; l.expires = now+30; assert(cluster_reserve(&a, &l, now));
  l.kind = CLUSTER_LEASE; assert(!cluster_reserve(&a, &l, now));
  assert(!cluster_available(&a, base+1, now));
  assert(cluster_available(&a, base+1, now+31));
  s = cluster_copy(&b); assert(s->leases[1].kind == CLUSTER_DECLINED); free(s);
  /* Both processes stay alive and allocate concurrently across a symmetric
     partition. Neither can observe the other's newly accepted clients. */
  pthread_mutex_lock(&a.lock); a.disconnected = 1; pthread_mutex_unlock(&a.lock);
  pthread_mutex_lock(&b.lock); b.disconnected = 1; pthread_mutex_unlock(&b.lock);
  {
    struct allocation x = { &a, request(base+100, 55, CLUSTER_LEASE), 0 };
    struct allocation y = { &b, request(base+104, 56, CLUSTER_LEASE), 0 };
    pthread_t tx, ty;
    assert(!pthread_create(&tx, NULL, allocate, &x));
    assert(!pthread_create(&ty, NULL, allocate, &y));
    assert(!pthread_join(tx, NULL) && !pthread_join(ty, NULL));
    assert(x.result && y.result);
  }
  assert(cluster_dns_set(&a, "simultaneous.example", "192.0.2.1", 0, now+1));
  assert(cluster_dns_set(&b, "simultaneous.example", "192.0.2.2", 0, now+2));
  no_overlap(&a, &b);
  pthread_mutex_lock(&a.lock); a.disconnected = 0; pthread_mutex_unlock(&a.lock);
  pthread_mutex_lock(&b.lock); b.disconnected = 0; pthread_mutex_unlock(&b.lock);
  assert(cluster_sync(&a, now));
  s = cluster_copy(&a); assert(s->leases[4].client[0] == 55 && s->leases[8].client[0] == 56);
  { int found = 0; for (i = 0; i < s->dns_count; i++) if (!strcmp(s->dns[i].name, "simultaneous.example"))
      { assert(!strcmp(s->dns[i].address, "192.0.2.2")); found = 1; } assert(found); }
  free(s);
  no_overlap(&a, &b); cluster_close(&a); cluster_close(&b);
  unlink(paths[0]); unlink(paths[1]);
  { char lock[520]; snprintf(lock, sizeof(lock), "%s.lock", paths[0]); unlink(lock);
    snprintf(lock, sizeof(lock), "%s.lock", paths[1]); unlink(lock); }
  assert(rmdir(dir) == 0);
  puts("cluster tests passed: sync, per-scope split, exhaustion, lost ACKs, concurrent requests, restart, DNS recovery, overrides, declines, corrupt state");
  return 0;
}
