/* Exercise the actual rfc2131.c OFFER/ACK path, not a model of DHCP. */
#include "../src/dnsmasq.h"
#include "../src/cluster.h"
#include <assert.h>
#include <dirent.h>

static const char *key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static struct in_addr other_server;
static unsigned int free_port(void)
{
  struct sockaddr_in a;
  socklen_t len = sizeof(a);
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(fd >= 0 && !bind(fd, (struct sockaddr *)&a, sizeof(a)));
  assert(!getsockname(fd, (struct sockaddr *)&a, &len)); close(fd); return ntohs(a.sin_port);
}
static size_t packet(int type, unsigned char client, struct in_addr requested, time_t now)
{
  struct dhcp_packet *p = daemon->dhcp_packet.iov_base;
  struct dhcp_context *c = daemon->dhcp;
  unsigned char *o;
  unsigned int cookie = htonl(DHCP_COOKIE);
  int inform = 0;
  size_t size;
  memset(p, 0, daemon->dhcp_packet.iov_len);
  p->op = BOOTREQUEST; p->htype = 1; p->hlen = 6; p->chaddr[0] = 2; p->chaddr[5] = client;
  p->xid = htonl(client); memcpy(p->options, &cookie, 4); o = p->options+4;
  *o++ = OPTION_MESSAGE_TYPE; *o++ = 1; *o++ = type;
  *o++ = OPTION_CLIENT_ID; *o++ = 2; *o++ = 1; *o++ = client;
  if (requested.s_addr)
    {
      *o++ = OPTION_REQUESTED_IP; *o++ = 4; memcpy(o, &requested.s_addr, 4); o += 4;
      if (type == DHCPREQUEST)
        {
          struct in_addr id = other_server.s_addr ? other_server : c->local;
          *o++ = OPTION_SERVER_IDENTIFIER; *o++ = 4; memcpy(o, &id.s_addr, 4); o += 4;
        }
    }
  *o++ = OPTION_END; size = (size_t)(o-(unsigned char *)p);
  c->current = NULL;
  return dhcp_reply(c, "test0", 1, size, now, 0, 1, &inform, 0, c->local, now, (struct in_addr){0});
}
static void scenario(const char *dir, unsigned int role, int deny)
{
  struct cluster_node peer;
  struct cluster_state *s;
  struct in_addr offered, zero = {0};
  struct dhcp_context *c;
  char config[512], shared[512], peerpath[512], statepath[512], local[64], remote[64], arg[540];
  char *args[] = { "cluster-dhcp-test", arg, NULL };
  FILE *f;
  unsigned int i, localport = free_port(), remoteport = free_port();
  time_t now = time(NULL);
  assert(localport != remoteport);
  snprintf(config, sizeof(config), "%s/node-%u-%d.conf", dir, role, deny);
  snprintf(shared, sizeof(shared), "%s/shared-%u-%d.conf", dir, role, deny);
  snprintf(peerpath, sizeof(peerpath), "%s/peer-%u-%d", dir, role, deny);
  snprintf(statepath, sizeof(statepath), "%s/state-%u-%d", dir, role, deny);
  snprintf(local, sizeof(local), "127.0.0.1:%u", localport);
  snprintf(remote, sizeof(remote), "127.0.0.1:%u", remoteport);
  f = fopen(shared, "w"); assert(f);
  fputs("dhcp-range=192.0.2.10,192.0.2.19,255.255.255.0,1h\n", f); fclose(f);
  assert(cluster_open(&peer, 3-role, remote, local, key, peerpath));
  if (role == CLUSTER_SECONDARY)
    {
      assert(cluster_set_config(&peer, "dhcp-range=192.0.2.10,192.0.2.19,255.255.255.0,1h\n"));
      assert(cluster_add_range(&peer, 0xc000020a, 0xc0000213));
    }
  assert(cluster_start(&peer));
  f = fopen(config, "w"); assert(f);
  fprintf(f, "port=0\nno-ping\nquiet-dhcp\ncluster-role=%s\ncluster-listen=%s\ncluster-peer=%s\n"
          "cluster-state=%s\ncluster-config=%s\ncluster-secret=%s\n",
          role == 1 ? "primary" : "secondary", local, remote, statepath, shared, key);
  fclose(f);
  snprintf(arg, sizeof(arg), "--conf-file=%s", config);
  rand_init(); read_opts(2, args, "test");
  dhcp_common_init(); set_option_bool(OPT_LEASE_RO); lease_init(now);
  c = daemon->dhcp; assert(c && !c->next);
  assert(inet_pton(AF_INET, "192.0.2.1", &c->local) == 1); c->router = c->local;
  assert(inet_pton(AF_INET, "192.0.2.255", &c->broadcast) == 1);
  c->flags |= CONTEXT_BRDCAST; c->current = NULL;
  dnsmasq_cluster_init(now);
  if (role == CLUSTER_SECONDARY) assert(cluster_sync(&peer, (uint64_t)now));
  dnsmasq_cluster_tick(now);

  if (deny)
    {
      /* A contradictory live peer must prevent a response, rather than
         being treated as an unreachable peer and silently overridden. */
      pthread_mutex_lock(&peer.lock);
      peer.state->leases[0].kind = CLUSTER_LEASE; peer.state->leases[0].expires = now+3600;
      peer.state->leases[0].client_len = 1; peer.state->leases[0].client[0] = 99;
      pthread_mutex_unlock(&peer.lock);
      assert(packet(DHCPDISCOVER, 1, zero, now) == 0);
      assert(packet(DHCPDISCOVER, 2, zero, now) == 0);
      cluster_close(&peer); return;
    }
  assert(packet(DHCPDISCOVER, 1, zero, now) > 0);
  offered = ((struct dhcp_packet *)daemon->dhcp_packet.iov_base)->yiaddr;
  assert(ntohl(offered.s_addr) == (role == 1 ? 0xc000020aU : 0xc0000213U));
  s = cluster_copy(&peer); assert(s);
  i = role == 1 ? 0 : 9;
  assert(s->leases[i].kind == CLUSTER_OFFER && s->leases[i].client[2] == 1); free(s);
  assert(packet(DHCPDISCOVER, 1, zero, now) > 0);
  assert(((struct dhcp_packet *)daemon->dhcp_packet.iov_base)->yiaddr.s_addr == offered.s_addr);
  assert(packet(DHCPDISCOVER, 2, zero, now) > 0);
  assert(ntohl(((struct dhcp_packet *)daemon->dhcp_packet.iov_base)->yiaddr.s_addr) ==
         (role == 1 ? 0xc000020bU : 0xc0000212U));
  assert(packet(DHCPREQUEST, 1, offered, now) > 0);
  assert(lease_find_by_addr(offered));
  s = cluster_copy(&peer); assert(s->leases[i].kind == CLUSTER_LEASE); free(s);
  /* A new client's preferred IP does not skip sequential allocation. */
  {
    struct in_addr preferred;
    preferred.s_addr = htonl(role == 1 ? 0xc000020eU : 0xc000020fU);
    assert(packet(DHCPDISCOVER, 3, preferred, now) > 0);
    assert(ntohl(((struct dhcp_packet *)daemon->dhcp_packet.iov_base)->yiaddr.s_addr) ==
           (role == 1 ? 0xc000020cU : 0xc0000211U));
  }
  /* Seeing the peer's selecting request must not generate a DHCPNAK. */
  {
    struct in_addr peer_address;
    set_option_bool(OPT_AUTHORITATIVE);
    other_server.s_addr = htonl(0xc0000202U);
    peer_address.s_addr = htonl(role == 1 ? 0xc0000213U : 0xc000020aU);
    assert(packet(DHCPREQUEST, 9, peer_address, now) == 0);
    other_server.s_addr = 0;
  }
  /* Three accepted addresses leave seven free: four for the primary and
     three for the secondary. The peer is now unavailable. */
  cluster_close(&peer);
  for (i = 4; i < (role == 1 ? 8U : 7U); i++)
    assert(packet(DHCPDISCOVER, (unsigned char)i, zero, now) > 0);
  assert(packet(DHCPDISCOVER, 8, zero, now) == 0);
  /* Renewal keeps the already allocated address, even when no free space remains. */
  assert(packet(DHCPREQUEST, 1, offered, now) > 0);
  assert(((struct dhcp_packet *)daemon->dhcp_packet.iov_base)->yiaddr.s_addr == offered.s_addr);
}
int main(void)
{
  char dir[] = "/tmp/dnsmasq-cluster-dhcp-XXXXXX";
  int role, status;
  DIR *d; struct dirent *entry;
  assert(mkdtemp(dir));
  for (role = 1; role <= 3; role++)
    {
      pid_t child = fork(); assert(child >= 0);
      if (!child) { scenario(dir, role == 3 ? 1 : (unsigned int)role, role == 3); _exit(0); }
      assert(waitpid(child, &status, 0) == child);
      assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
  d = opendir(dir); assert(d);
  while ((entry = readdir(d)))
    if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, ".."))
      {
        char path[1024];
        assert(strlen(dir) + strlen(entry->d_name) + 2 < sizeof(path));
        strcpy(path, dir); strcat(path, "/"); strcat(path, entry->d_name); assert(!unlink(path));
      }
  closedir(d); assert(!rmdir(dir));
  puts("DHCP packet tests passed: sequential opposite allocation, peer-accepted OFFER/ACK, partition exhaustion, renewal, peer rejection");
  return 0;
}
