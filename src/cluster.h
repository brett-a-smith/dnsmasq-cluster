/* Two-node DHCPv4 clustering. GPL-2.0-or-later, like dnsmasq. */
#ifndef DNSMASQ_CLUSTER_H
#define DNSMASQ_CLUSTER_H
#include <stdint.h>
#include <stddef.h>
#include <pthread.h>
#include <netinet/in.h>

#define CLUSTER_OVERRIDE 256
#define CLUSTER_PRIMARY 1
#define CLUSTER_SECONDARY 2
#define CLUSTER_MAX_ADDRS 4096
#define CLUSTER_MAX_DNS 1024
#define CLUSTER_CONFIG_SIZE 32768
#define CLUSTER_CLIENT_SIZE 256
#define CLUSTER_NAME_SIZE 256
#define CLUSTER_OFFER 1
#define CLUSTER_LEASE 2
#define CLUSTER_RELEASED 3
#define CLUSTER_DECLINED 4

struct cluster_lease {
  uint32_t ip, scope;
  uint64_t serial, expires;
  unsigned int owner, kind, client_len, hwtype, hwlen;
  unsigned char client[CLUSTER_CLIENT_SIZE], hw[16];
  char name[CLUSTER_NAME_SIZE];
};
struct cluster_dns {
  char name[CLUSTER_NAME_SIZE], address[INET6_ADDRSTRLEN];
  uint64_t serial, expires;
  unsigned int writer, deleted;
};
struct cluster_state {
  uint64_t clock;
  unsigned int ready, count, dns_count, override, promoted, override_seen;
  char config[CLUSTER_CONFIG_SIZE], source[CLUSTER_CONFIG_SIZE];
  struct cluster_lease leases[CLUSTER_MAX_ADDRS];
  struct cluster_dns dns[CLUSTER_MAX_DNS];
};
struct cluster_node {
  unsigned int role;
  int fd, lockfd, stopping, started, failed;
#ifdef CLUSTER_TEST
  unsigned int drop_ack_type, disconnected;
#endif
  unsigned int changed, consumed;
  struct sockaddr_in listen, peer;
  char secret[65], *path;
  pthread_t thread;
  pthread_mutex_t lock, sync_lock;
  struct cluster_state *state;
};

int cluster_open(struct cluster_node *, unsigned int, const char *, const char *,
                 const char *, const char *);
int cluster_endpoint_valid(const char *);
int cluster_start(struct cluster_node *);
void cluster_close(struct cluster_node *);
int cluster_set_config(struct cluster_node *, const char *);
int cluster_add_range(struct cluster_node *, uint32_t, uint32_t);
int cluster_sync(struct cluster_node *, uint64_t);
int cluster_fetch_config(struct cluster_node *, char *, size_t);
int cluster_owns(struct cluster_node *, uint32_t);
int cluster_available(struct cluster_node *, uint32_t, uint64_t);
int cluster_reserve(struct cluster_node *, const struct cluster_lease *, uint64_t);
int cluster_release(struct cluster_node *, uint32_t, const unsigned char *, size_t, uint64_t);
int cluster_seed_lease(struct cluster_node *, const struct cluster_lease *, uint64_t);
int cluster_set_source(struct cluster_node *, const char *);
int cluster_dns_set(struct cluster_node *, const char *, const char *, int, uint64_t);
struct cluster_state *cluster_copy(struct cluster_node *);
int cluster_is_changed(struct cluster_node *);
#endif
