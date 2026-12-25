/* dnsmasq integration for the native two-node cluster. GPL-2.0-or-later. */
#include "dnsmasq.h"
#if defined(HAVE_CLUSTER) && defined(HAVE_DHCP)
#include "cluster.h"

static struct cluster_node node;
static int enabled;
static char *active_config;
static time_t last_tick;

static char *read_text(const char *path)
{
  FILE *f = fopen(path, "r");
  char *text;
  size_t n;
  if (!f) return NULL;
  text = malloc(CLUSTER_CONFIG_SIZE);
  if (!text) { fclose(f); return NULL; }
  n = fread(text, 1, CLUSTER_CONFIG_SIZE-1, f);
  if (ferror(f) || !feof(f)) { free(text); fclose(f); return NULL; }
  text[n] = 0; fclose(f); return text;
}
static int write_text(const char *path, const char *text)
{
  char *tmp = malloc(strlen(path)+16);
  int fd, ok = 0;
  size_t left = strlen(text);
  struct stat st;
  int existed = stat(path, &st) == 0;
  const char *p = text;
  if (!tmp) return 0;
  sprintf(tmp, "%s.XXXXXX", path);
  if ((fd = mkstemp(tmp)) >= 0)
    {
      while (left)
        {
          ssize_t n = write(fd, p, left);
          if (n < 0 && errno == EINTR) continue;
          if (n <= 0) break;
          p += n; left -= n;
        }
      ok = !left && fchmod(fd, existed ? (st.st_mode & 0777) : 0644) == 0;
      if (ok && existed && geteuid() == 0 && fchown(fd, st.st_uid, st.st_gid)) ok = 0;
      if (ok) ok = fsync(fd) == 0;
      if (close(fd)) ok = 0;
      if (ok) ok = rename(tmp, path) == 0;
      unlink(tmp);
    }
  free(tmp); return ok;
}
/* Persist role promotion and the removal of a consumed override in the
   bootstrap file which supplied cluster-role. Keep credentials and local
   interface settings out of the synchronised service configuration. */
static int rewrite_bootstrap(int promote)
{
  char *text, *out, *line, *saveptr;
  size_t used = 0;
  int ok = 1;
  if (!daemon->cluster_bootstrap) return 1;
  text = read_text(daemon->cluster_bootstrap);
  out = malloc(CLUSTER_CONFIG_SIZE);
  if (!text || !out) { free(text); free(out); return 0; }
  out[0] = 0;
  for (line = strtok_r(text, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr))
    {
      const char *p = line;
      size_t len;
      while (isspace((unsigned char)*p)) p++;
      if (!strncmp(p, "split-brain-override", 20) && (!p[20] || isspace((unsigned char)p[20]) || p[20] == '#')) continue;
      if (promote && !strncmp(p, "cluster-peer", 12) && (p[12] == '=' || isspace((unsigned char)p[12]))) continue;
      if (promote && !strncmp(p, "cluster-role", 12) && (p[12] == '=' || isspace((unsigned char)p[12]))) line = "cluster-role=primary";
      len = strlen(line);
      if (used + len + 2 >= CLUSTER_CONFIG_SIZE) { ok = 0; break; }
      memcpy(out+used, line, len); used += len; out[used++] = '\n'; out[used] = 0;
    }
  if (ok) ok = write_text(daemon->cluster_bootstrap, out);
  free(text); free(out); return ok;
}

/* The shared file is the primary's portable service configuration. Node
   identity, credentials, files and listener binding remain local. */
static int portable_config(const char *text)
{
  static const char *forbidden[] = {
    "cluster-", "split-brain-override", "conf-file", "conf-dir", "conf-script",
    "dhcp-leasefile", "leasefile-ro", "user", "group", "pid-file", "port",
    "interface", "except-interface", "listen-address", "bind-interfaces",
    "bind-dynamic", "log-facility", "addn-hosts", "hostsdir", "dhcp-hostsfile",
    "dhcp-optsfile", "dhcp-script", "enable-ra", "ra-param", "dhcp-alternate-port"
  };
  char *copy = strdup(text), *line, *saveptr;
  unsigned int i;
  int ok = 1;
  if (!copy) return 0;
  for (line = strtok_r(copy, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr))
    {
      while (isspace((unsigned char)*line)) line++;
      if (!*line || *line == '#') continue;
      for (i = 0; i < sizeof(forbidden)/sizeof(forbidden[0]); i++)
        {
          size_t len = strlen(forbidden[i]);
          if (!strncmp(line, forbidden[i], len) &&
              (i == 0 || !line[len] || line[len] == '=' || isspace((unsigned char)line[len]))) ok = 0;
        }
      /* IPv6 scopes require a separate failover protocol, not IPv4 splitting. */
      if (!strncmp(line, "dhcp-range", 10) && strchr(line, ':')) ok = 0;
    }
  free(copy); return ok;
}

void dnsmasq_cluster_prepare(int testmode)
{
  char *text;
  unsigned int role;
  struct cluster_state *s;
  if (!daemon->cluster_role)
    {
      if (daemon->cluster_peer || daemon->cluster_listen || daemon->cluster_state ||
          daemon->cluster_config || daemon->cluster_secret || daemon->cluster_dns_file || daemon->cluster_override)
        die(_("cluster-role is required"), NULL, EC_BADCONF);
      return;
    }
  if (!strcmp(daemon->cluster_role, "primary")) role = CLUSTER_PRIMARY;
  else if (!strcmp(daemon->cluster_role, "secondary")) role = CLUSTER_SECONDARY;
  else { die(_("cluster-role must be primary or secondary"), NULL, EC_BADCONF); return; }
  if (!daemon->cluster_listen || (!daemon->cluster_peer && role == CLUSTER_SECONDARY && !daemon->cluster_override) || !daemon->cluster_state ||
      !daemon->cluster_config || !daemon->cluster_secret || strlen(daemon->cluster_secret) != 64)
    die(_("cluster-listen, cluster-peer, cluster-state, cluster-config and a 64-character cluster-secret are required"), NULL, EC_BADCONF);
  if (!cluster_endpoint_valid(daemon->cluster_listen) ||
      (daemon->cluster_peer && !cluster_endpoint_valid(daemon->cluster_peer)))
    die(_("cluster endpoints must be explicit IPv4 addresses and ports"), NULL, EC_BADCONF);
  if (*daemon->cluster_state != '/' || *daemon->cluster_config != '/' ||
      (daemon->cluster_dns_file && *daemon->cluster_dns_file != '/'))
    die(_("cluster file paths must be absolute"), NULL, EC_BADCONF);
  if (daemon->cluster_bootstrap && *daemon->cluster_bootstrap != '/')
    {
      char *absolute = realpath(daemon->cluster_bootstrap, NULL);
      if (!absolute) die(_("cannot resolve cluster bootstrap path"), NULL, EC_FILE);
      free(daemon->cluster_bootstrap); daemon->cluster_bootstrap = absolute;
    }
  if (testmode)
    {
      text = read_text(daemon->cluster_config);
      if (!text || !portable_config(text)) die(_("invalid cluster shared configuration"), NULL, EC_BADCONF);
      free(text); return;
    }
  if (!cluster_open(&node, role | (daemon->cluster_override ? CLUSTER_OVERRIDE : 0),
                    daemon->cluster_listen, daemon->cluster_peer ? daemon->cluster_peer : "", daemon->cluster_secret, daemon->cluster_state))
    die(_("cannot initialise cluster listener or durable state"), NULL, EC_BADCONF);
  enabled = 1;
  if (node.role == CLUSTER_PRIMARY)
    {
      /* A promoted secondary retains the primary's last accepted config,
         rather than trusting edits to its cached shared file. */
      s = cluster_copy(&node);
      text = s && s->promoted && role == CLUSTER_SECONDARY ? strdup(s->config) : read_text(daemon->cluster_config);
      free(s);
      if (!text || !portable_config(text) || !cluster_set_config(&node, text))
        die(_("cannot read primary cluster configuration"), NULL, EC_BADCONF);
    }
  else
    {
      text = malloc(CLUSTER_CONFIG_SIZE);
      if (!text) die(_("cannot allocate cluster configuration"), NULL, EC_NOMEM);
      if (!cluster_fetch_config(&node, text, CLUSTER_CONFIG_SIZE))
        {
          s = cluster_copy(&node);
          if (!s || !s->ready || !*s->config) die(_("secondary must synchronise with primary before first startup"), NULL, EC_BADCONF);
          strcpy(text, s->config); free(s);
        }
      if (!portable_config(text)) die(_("invalid primary cluster configuration"), NULL, EC_BADCONF);
    }
  if (!write_text(daemon->cluster_config, text)) die(_("cannot write cluster configuration cache"), NULL, EC_FILE);
  active_config = text;
  s = cluster_copy(&node);
  if (s && s->promoted && role == CLUSTER_SECONDARY && !rewrite_bootstrap(1))
    die(_("cannot persist cluster promotion"), NULL, EC_FILE);
  free(s);
}

int dnsmasq_cluster_enabled(void) { return enabled; }
int dnsmasq_cluster_fd(int which) { return enabled ? (which ? node.lockfd : node.fd) : -1; }
int dnsmasq_cluster_secondary(void) { return enabled && node.role == CLUSTER_SECONDARY; }
int dnsmasq_cluster_owned(struct in_addr addr)
{ return !enabled || cluster_owns(&node, ntohl(addr.s_addr)); }
int dnsmasq_cluster_available(struct in_addr addr, time_t now)
{ return !enabled || cluster_available(&node, ntohl(addr.s_addr), (uint64_t)now); }

static void make_lease(struct cluster_lease *l, struct in_addr addr,
                       const unsigned char *hw, int hwlen, int hwtype,
                       const unsigned char *clid, int clidlen, const char *name,
                       uint64_t expires, unsigned int kind)
{
  memset(l, 0, sizeof(*l)); l->ip = ntohl(addr.s_addr); l->expires = expires; l->kind = kind;
  l->hwlen = (unsigned int)hwlen; l->hwtype = (unsigned int)hwtype;
  if (hwlen > 0 && hwlen <= 16) memcpy(l->hw, hw, hwlen);
  if (clid && clidlen > 0 && clidlen < CLUSTER_CLIENT_SIZE)
    { l->client[0] = 1; memcpy(l->client+1, clid, clidlen); l->client_len = clidlen+1; }
  else if (hwlen > 0 && hwlen <= 16)
    { l->client[0] = 0; l->client[1] = (unsigned char)hwtype; memcpy(l->client+2, hw, hwlen); l->client_len = hwlen+2; }
  if (name) safe_strncpy(l->name, name, sizeof(l->name));
}
int dnsmasq_cluster_claim(struct in_addr addr, const unsigned char *hw, int hwlen, int hwtype,
                          const unsigned char *clid, int clidlen, const char *name,
                          unsigned int duration, time_t now, int commit)
{
  struct cluster_lease l;
  if (!enabled) return 1;
  if (hwlen > 16 || clidlen > 255) return 0;
  make_lease(&l, addr, hw, hwlen, hwtype, clid, clidlen, name,
             duration == 0xffffffff ? 0 : (uint64_t)now + duration,
             commit ? CLUSTER_LEASE : CLUSTER_OFFER);
  return cluster_reserve(&node, &l, (uint64_t)now);
}
int dnsmasq_cluster_offer(struct dhcp_context *context, struct dhcp_netid *tags,
                         const unsigned char *hw, int hwlen, int hwtype,
                         const unsigned char *clid, int clidlen, time_t now, struct in_addr *addr)
{
  struct cluster_lease client;
  struct cluster_state *s;
  unsigned int i;
  int found = 0;
  if (!enabled || !(s = cluster_copy(&node))) return 0;
  make_lease(&client, (struct in_addr){0}, hw, hwlen, hwtype, clid, clidlen, NULL, 0, CLUSTER_OFFER);
  for (i = 0; i < s->count; i++)
    {
      struct cluster_lease *l = &s->leases[i];
      struct in_addr candidate;
      candidate.s_addr = htonl(l->ip);
      if (l->kind == CLUSTER_OFFER && l->owner == node.role && l->expires > (uint64_t)now &&
          l->client_len == client.client_len && !memcmp(l->client, client.client, client.client_len) &&
          address_available(context, candidate, tags) && !config_find_by_address(daemon->dhcp_conf, candidate))
        { *addr = candidate; found = 1; break; }
    }
  free(s); return found;
}
void dnsmasq_cluster_release(struct dhcp_lease *lease, time_t now)
{
  struct cluster_lease l;
  if (!enabled || !lease) return;
  make_lease(&l, lease->addr, lease->hwaddr, lease->hwaddr_len, lease->hwaddr_type,
             lease->clid, lease->clid_len, lease->fqdn ? lease->fqdn : lease->hostname,
             (uint64_t)now, CLUSTER_RELEASED);
  cluster_release(&node, l.ip, l.client, l.client_len, (uint64_t)now);
}
void dnsmasq_cluster_decline(struct in_addr addr, const unsigned char *hw, int hwlen, int hwtype,
                            const unsigned char *clid, int clidlen, time_t now)
{
  struct cluster_lease l;
  if (!enabled) return;
  make_lease(&l, addr, hw, hwlen, hwtype, clid, clidlen, NULL,
             (uint64_t)now + DECLINE_BACKOFF, CLUSTER_DECLINED);
  cluster_reserve(&node, &l, (uint64_t)now);
}

void dnsmasq_cluster_init(time_t now)
{
  struct cluster_state *s;
  struct dhcp_context *c;
  unsigned int i, count = 0;
  int initial_import;
  if (!enabled) return;
  if (daemon->doing_dhcp6 || daemon->doing_ra || daemon->relay6 || daemon->bootp_dynamic)
    die(_("clustering supports DHCPv4 only, without BOOTP or router advertisements"), NULL, EC_BADCONF);
  s = cluster_copy(&node);
  if (!s) die(_("cannot allocate cluster state"), NULL, EC_NOMEM);
  initial_import = s->count == 0;
  /* Check that the parsed scopes exactly match durable ownership on restart. */
  for (c = daemon->dhcp; c; c = c->next)
    {
      uint32_t ip, first = ntohl(c->start.s_addr), last = ntohl(c->end.s_addr);
      if (c->flags & (CONTEXT_STATIC | CONTEXT_PROXY)) die(_("cluster ranges must be dynamic IPv4 ranges"), NULL, EC_BADCONF);
      if (last < first || (uint64_t)last-first+1 > CLUSTER_MAX_ADDRS-count)
        die(_("cluster supports at most 4096 addresses"), NULL, EC_BADCONF);
      count += last-first+1;
      if (!s->count)
        { if (node.role == CLUSTER_PRIMARY && !cluster_add_range(&node, first, last)) die(_("cannot initialise cluster range"), NULL, EC_BADCONF); }
      else
        for (ip = first;; ip++)
          {
            for (i = 0; i < s->count && s->leases[i].ip != ip; i++);
            if (i == s->count) die(_("cluster scope change requires a drained cluster"), NULL, EC_BADCONF);
            if (ip == last) break;
          }
    }
  if (s->count && count != s->count) die(_("cluster scope differs from durable state"), NULL, EC_BADCONF);
  free(s); s = cluster_copy(&node);
  /* Import primary's pre-existing leases before the initial split. */
  if (node.role == CLUSTER_PRIMARY && s && initial_import)
    for (i = 0; i < s->count; i++)
      {
        struct in_addr a; struct dhcp_lease *lease; struct cluster_lease l;
        a.s_addr = htonl(s->leases[i].ip);
        if ((lease = lease_find_by_addr(a)))
          {
            make_lease(&l, a, lease->hwaddr, lease->hwaddr_len, lease->hwaddr_type, lease->clid, lease->clid_len,
                       lease->fqdn ? lease->fqdn : lease->hostname, (uint64_t)lease->expires, CLUSTER_LEASE);
            if (!cluster_seed_lease(&node, &l, (uint64_t)now)) die(_("cannot import cluster lease"), NULL, EC_FILE);
          }
      }
  free(s);
  if (!cluster_start(&node)) die(_("cannot start cluster peer listener"), NULL, EC_MISC);
}

static void import_leases(struct cluster_state *s, time_t now)
{
  unsigned int i;
  for (i = 0; i < s->count; i++)
    {
      struct cluster_lease *l = &s->leases[i];
      struct in_addr addr;
      struct dhcp_lease *lease;
      unsigned char *clid = NULL;
      int clidlen = 0;
      addr.s_addr = htonl(l->ip); lease = lease_find_by_addr(addr);
      if (l->kind != CLUSTER_LEASE || (l->expires && l->expires <= (uint64_t)now))
        { if (lease) lease_prune(lease, now); continue; }
      if (l->client_len && l->client[0] == 1) { clid = l->client+1; clidlen = l->client_len-1; }
      if (lease && (lease->hwaddr_len != (int)l->hwlen || lease->hwaddr_type != (int)l->hwtype ||
                    memcmp(lease->hwaddr, l->hw, l->hwlen)))
        { lease_prune(lease, now); lease = NULL; }
      if (!lease && !(lease = lease4_allocate(addr))) continue;
      lease_set_hwaddr(lease, l->hw, clid, l->hwlen, l->hwtype, clidlen, now, 0);
      if (*l->name) lease_set_hostname(lease, l->name, 0, NULL, NULL);
      lease_set_expires(lease, l->expires ? (unsigned int)(l->expires-(uint64_t)now) : 0xffffffff, now);
    }
}
struct source_record { char name[CLUSTER_NAME_SIZE], address[INET6_ADDRSTRLEN]; };
static int source_parse(char *text, struct source_record *records)
{
  char *line, *saveptr;
  int count = 0;
  for (line = strtok_r(text, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr))
    {
      char extra;
      unsigned char addr[16];
      while (isspace((unsigned char)*line)) line++;
      if (!*line || *line == '#') continue;
      if (count == CLUSTER_MAX_DNS || sscanf(line, "%45s %255s %c", records[count].address, records[count].name, &extra) != 2 ||
          (inet_pton(AF_INET, records[count].address, addr) != 1 && inet_pton(AF_INET6, records[count].address, addr) != 1)) return -1;
      { char *p; for (p = records[count].name; *p; p++) *p = (char)tolower((unsigned char)*p); }
      count++;
    }
  return count;
}
static void update_dns_source(struct cluster_state *s, time_t now)
{
  char *text, *copy, *oldcopy;
  struct source_record *old, *new;
  int i, j, nold, nnew, ok = 1;
  if (!daemon->cluster_dns_file || !(text = read_text(daemon->cluster_dns_file))) return;
  if (!strcmp(text, s->source)) { free(text); return; }
  copy = strdup(text); oldcopy = strdup(s->source);
  old = calloc(CLUSTER_MAX_DNS, sizeof(*old)); new = calloc(CLUSTER_MAX_DNS, sizeof(*new));
  if (!copy || !oldcopy || !old || !new) goto done;
  nold = source_parse(oldcopy, old); nnew = source_parse(copy, new);
  if (nold < 0 || nnew < 0) { my_syslog(LOG_ERR, _("invalid cluster-dns-file")); goto done; }
  for (i = 0; i < nold; i++)
    {
      for (j = 0; j < nnew && strcmp(old[i].name, new[j].name); j++);
      if (j == nnew && !cluster_dns_set(&node, old[i].name, "", 1, (uint64_t)now)) ok = 0;
    }
  for (i = 0; i < nnew; i++)
    {
      for (j = 0; j < nold && (strcmp(new[i].name, old[j].name) || strcmp(new[i].address, old[j].address)); j++);
      if (j == nold && !cluster_dns_set(&node, new[i].name, new[i].address, 0, (uint64_t)now)) ok = 0;
    }
  if (ok) cluster_set_source(&node, text);
 done:
  free(old); free(new); free(copy); free(oldcopy); free(text);
}
void dnsmasq_cluster_tick(time_t now)
{
  struct cluster_state *s;
  char *text;
  if (!enabled || last_tick == now) return;
  last_tick = now;
  if (node.role == CLUSTER_PRIMARY)
    {
      text = read_text(daemon->cluster_config);
      if (text && portable_config(text)) cluster_set_config(&node, text);
      free(text);
      cluster_sync(&node, (uint64_t)now);
    }
  s = cluster_copy(&node);
  if (!s) return;
  if (daemon->cluster_override && !s->override)
    {
      if (rewrite_bootstrap(0)) daemon->cluster_override = 0;
      else my_syslog(LOG_ERR, _("cannot remove consumed split-brain-override"));
    }
  if (s->ready && *s->config && strcmp(s->config, active_config))
    {
      /* Arbitrary dnsmasq options cannot safely be hot-applied. Persist the
         primary's file and restart through the configured service manager. */
      if (!portable_config(s->config) || !write_text(daemon->cluster_config, s->config))
        { my_syslog(LOG_ERR, _("cannot apply primary cluster configuration")); exit(EC_FILE); }
      my_syslog(LOG_WARNING, _("cluster configuration changed: restarting via service manager"));
      exit(75);
    }
  update_dns_source(s, now);
  if (cluster_is_changed(&node))
    {
      free(s); s = cluster_copy(&node);
      if (s) { import_leases(s, now); lease_update_file(now); lease_update_dns(1); }
    }
  free(s);
}
void dnsmasq_cluster_cache(time_t now)
{
  struct cluster_state *s;
  unsigned int i;
  if (!enabled || !(s = cluster_copy(&node))) return;
  for (i = 0; i < s->dns_count; i++)
    {
      struct cluster_dns *d = &s->dns[i];
      union all_addr addr;
      int family = strchr(d->address, ':') ? AF_INET6 : AF_INET;
      if (!d->deleted && (!d->expires || d->expires > (uint64_t)now) && inet_pton(family, d->address, &addr) == 1)
        cache_add_dhcp_entry(d->name, family, &addr, d->expires ? (time_t)d->expires : 0);
    }
  free(s);
}
#else
void dnsmasq_cluster_prepare(int testmode)
{
  (void)testmode;
  if (daemon->cluster_role || daemon->cluster_peer || daemon->cluster_listen || daemon->cluster_state ||
      daemon->cluster_config || daemon->cluster_secret || daemon->cluster_dns_file || daemon->cluster_override)
    die(_("clustering requires HAVE_CLUSTER and DHCP support"), NULL, EC_BADCONF);
}
int dnsmasq_cluster_enabled(void) { return 0; }
int dnsmasq_cluster_fd(int which) { (void)which; return -1; }
int dnsmasq_cluster_secondary(void) { return 0; }
int dnsmasq_cluster_owned(struct in_addr addr) { (void)addr; return 1; }
int dnsmasq_cluster_available(struct in_addr addr, time_t now) { (void)addr; (void)now; return 1; }
#ifdef HAVE_DHCP
int dnsmasq_cluster_claim(struct in_addr addr, const unsigned char *hw, int hwlen, int hwtype,
                          const unsigned char *clid, int clidlen, const char *name,
                          unsigned int duration, time_t now, int commit)
{ (void)addr; (void)hw; (void)hwlen; (void)hwtype; (void)clid; (void)clidlen; (void)name; (void)duration; (void)now; (void)commit; return 1; }
void dnsmasq_cluster_release(struct dhcp_lease *lease, time_t now) { (void)lease; (void)now; }
int dnsmasq_cluster_offer(struct dhcp_context *context, struct dhcp_netid *tags,
                         const unsigned char *hw, int hwlen, int hwtype,
                         const unsigned char *clid, int clidlen, time_t now, struct in_addr *addr)
{ (void)context; (void)tags; (void)hw; (void)hwlen; (void)hwtype; (void)clid; (void)clidlen; (void)now; (void)addr; return 0; }
void dnsmasq_cluster_decline(struct in_addr addr, const unsigned char *hw, int hwlen, int hwtype,
                            const unsigned char *clid, int clidlen, time_t now)
{ (void)addr; (void)hw; (void)hwlen; (void)hwtype; (void)clid; (void)clidlen; (void)now; }
#endif
void dnsmasq_cluster_init(time_t now) { (void)now; }
void dnsmasq_cluster_tick(time_t now) { (void)now; }
void dnsmasq_cluster_cache(time_t now) { (void)now; }
#endif
