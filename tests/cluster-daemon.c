/* End-to-end native daemon tests. No root or DHCP interface required. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <errno.h>

static pid_t children[2];
static char dir[] = "/tmp/dnsmasq-cluster-daemon-XXXXXX";
static char bootstrap[2][512], shared[2][512], source[2][512], logs[2][512];
static unsigned int dnsport[2], peerport[2];
static const char *key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static void stop_node(int i)
{
  int status;
  if (children[i] > 0) { kill(children[i], SIGTERM); while (waitpid(children[i], &status, 0) < 0 && errno == EINTR); children[i] = 0; }
}
static void fail(const char *what, int line)
{
  int i;
  fprintf(stderr, "daemon cluster test failed at line %d: %s\n", line, what);
  for (i = 0; i < 2; i++)
    {
      FILE *f; char b[1024]; size_t n;
      stop_node(i); fprintf(stderr, "node %d log:\n", i);
      if ((f = fopen(logs[i], "r"))) { while ((n = fread(b, 1, sizeof(b), f))) fwrite(b, 1, n, stderr); fclose(f); }
    }
  fprintf(stderr, "Test files retained in %s\n", dir); exit(1);
}
#define CHECK(x) do { if (!(x)) fail(#x, __LINE__); } while (0)
static void write_text(const char *path, const char *s)
{
  FILE *f = fopen(path, "w"); CHECK(f); CHECK(fputs(s, f) >= 0); CHECK(!fclose(f));
}
static int contains(const char *path, const char *needle)
{
  FILE *f = fopen(path, "r"); char b[8192]; size_t n;
  if (!f) return 0;
  n = fread(b, 1, sizeof(b)-1, f); b[n] = 0; fclose(f); return strstr(b, needle) != NULL;
}
static unsigned int free_port(void)
{
  struct sockaddr_in a;
  socklen_t n = sizeof(a);
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
  CHECK(getsockname(fd, (struct sockaddr *)&a, &n) == 0); close(fd); return ntohs(a.sin_port);
}
static void configure(int i, int override)
{
  char b[8192];
  snprintf(b, sizeof(b), "no-hosts\nno-resolv\nbind-interfaces\nlisten-address=127.0.0.1\nport=%u\n"
           "pid-file=%s/pid%d\ncluster-role=%s\ncluster-listen=127.0.0.1:%u\ncluster-peer=127.0.0.1:%u\n"
           "cluster-state=%s/state%d\ncluster-config=%s\ncluster-dns-file=%s\ncluster-secret=%s\n%s",
           dnsport[i], dir, i, i ? "secondary" : "primary", peerport[i], peerport[1-i],
           dir, i, shared[i], source[i], key, override ? "split-brain-override\n" : "");
  write_text(bootstrap[i], b);
  CHECK(chmod(bootstrap[i], 0600) == 0);
}
static void start_node(int i)
{
  int fd;
  char confarg[540];
  snprintf(confarg, sizeof(confarg), "--conf-file=%s", bootstrap[i]);
  CHECK(!children[i]);
  children[i] = fork(); CHECK(children[i] >= 0);
  if (!children[i])
    {
      fd = open(logs[i], O_WRONLY | O_CREAT | O_APPEND, 0600);
      if (fd >= 0) { dup2(fd, STDOUT_FILENO); dup2(fd, STDERR_FILENO); close(fd); }
      execl("./src/dnsmasq", "dnsmasq", "--no-daemon", confarg, (char *)NULL);
      _exit(127);
    }
}
static unsigned int u16(const unsigned char *p) { return ((unsigned int)p[0] << 8) | p[1]; }
static size_t skip_name(const unsigned char *b, size_t n, size_t p)
{
  while (p < n)
    {
      unsigned int len = b[p++];
      if (!len) return p;
      if ((len & 0xc0) == 0xc0) return p < n ? p+1 : n+1;
      if (len > 63 || len > n-p) return n+1;
      p += len;
    }
  return n+1;
}
static int query(int i, const char *name, const char *expected)
{
  unsigned char b[2048] = { 0x12, 0x34, 1, 0, 0, 1 };
  char copy[256], *label, *save;
  struct sockaddr_in addr;
  struct timeval tv = { 0, 150000 };
  unsigned int answers, j;
  size_t p = 12;
  ssize_t n;
  int fd = socket(AF_INET, SOCK_DGRAM, 0), ok = 0;
  if (fd < 0 || strlen(name) >= sizeof(copy)) { if (fd >= 0) close(fd); return 0; }
  strcpy(copy, name);
  for (label = strtok_r(copy, ".", &save); label; label = strtok_r(NULL, ".", &save))
    { size_t len = strlen(label); b[p++] = (unsigned char)len; memcpy(b+p, label, len); p += len; }
  b[p++] = 0; b[p++] = 0; b[p++] = strchr(expected, ':') ? 28 : 1; b[p++] = 0; b[p++] = 1;
  memset(&addr, 0, sizeof(addr)); addr.sin_family = AF_INET; addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); addr.sin_port = htons(dnsport[i]);
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  if (sendto(fd, b, p, 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) goto done;
  n = recv(fd, b, sizeof(b), 0);
  if (n < 12 || b[0] != 0x12 || b[1] != 0x34 || (b[3] & 15)) goto done;
  answers = u16(b+6); p = skip_name(b, (size_t)n, 12) + 4;
  for (j = 0; j < answers; j++)
    {
      unsigned int type, len;
      char text[INET6_ADDRSTRLEN];
      p = skip_name(b, (size_t)n, p);
      if (p+10 > (size_t)n) break;
      type = u16(b+p); len = u16(b+p+8); p += 10;
      if (len > (size_t)n-p) break;
      if ((type == 1 && len == 4) || (type == 28 && len == 16))
        if (inet_ntop(type == 1 ? AF_INET : AF_INET6, b+p, text, sizeof(text)) && !strcmp(text, expected)) ok = 1;
      p += len;
    }
 done:
  close(fd); return ok;
}
static void wait_answer(int i, const char *name, const char *address)
{
  unsigned int j;
  for (j = 0; j < 100; j++)
    {
      int status;
      if (waitpid(children[i], &status, WNOHANG) == children[i]) { children[i] = 0; fail("daemon exited before expected answer", __LINE__); }
      if (query(i, name, address)) return;
      usleep(100000);
    }
  fail(name, __LINE__);
}
static void wait_restart(int i)
{
  unsigned int j;
  int status;
  for (j = 0; j < 100; j++)
    {
      if (waitpid(children[i], &status, WNOHANG) == children[i])
        { children[i] = 0; CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 75); return; }
      usleep(100000);
    }
  fail("configuration restart request", __LINE__);
}
int main(void)
{
  int i;
  CHECK(mkdtemp(dir));
  for (i = 0; i < 2; i++)
    {
      dnsport[i] = free_port(); peerport[i] = free_port();
      snprintf(bootstrap[i], sizeof(bootstrap[i]), "%s/node%d.conf", dir, i);
      snprintf(shared[i], sizeof(shared[i]), "%s/shared%d.conf", dir, i);
      snprintf(source[i], sizeof(source[i]), "%s/records%d", dir, i);
      snprintf(logs[i], sizeof(logs[i]), "%s/log%d", dir, i);
      write_text(source[i], "");
    }
  configure(0, 0); configure(1, 0);
  write_text(shared[0], "local=/example/\nhost-record=ready.example,192.0.2.9\n");
  write_text(shared[1], "host-record=wrong.example,192.0.2.99\n");
  start_node(0); wait_answer(0, "ready.example", "192.0.2.9");
  start_node(1); wait_answer(1, "ready.example", "192.0.2.9");
  CHECK(!contains(shared[1], "wrong.example"));
  write_text(source[0], "192.0.2.10 live.example\n2001:db8::10 v6.example\n");
  wait_answer(0, "live.example", "192.0.2.10"); wait_answer(1, "live.example", "192.0.2.10");
  wait_answer(1, "v6.example", "2001:db8::10");

  /* Independent edits while disconnected, followed by newest-write recovery. */
  stop_node(1);
  write_text(source[0], "192.0.2.20 conflict.example\n"); wait_answer(0, "conflict.example", "192.0.2.20");
  stop_node(0); start_node(1); wait_answer(1, "ready.example", "192.0.2.9");
  write_text(source[1], "192.0.2.21 conflict.example\n"); wait_answer(1, "conflict.example", "192.0.2.21");
  start_node(0); wait_answer(0, "conflict.example", "192.0.2.21");
  wait_answer(1, "conflict.example", "192.0.2.21");

  /* Changed primary configuration is copied and both processes request a
     restart. The test performs the service manager's restart operation. */
  write_text(shared[0], "local=/example/\nhost-record=ready.example,192.0.2.9\nhost-record=changed.example,192.0.2.30\n");
  wait_restart(0); wait_restart(1);
  start_node(0); wait_answer(0, "changed.example", "192.0.2.30");
  start_node(1); wait_answer(1, "changed.example", "192.0.2.30");

  stop_node(1); stop_node(0); configure(0, 1); start_node(0);
  wait_answer(0, "changed.example", "192.0.2.30"); start_node(1);
  wait_answer(1, "changed.example", "192.0.2.30");
  for (i = 0; i < 100 && contains(bootstrap[0], "split-brain-override"); i++) usleep(100000);
  CHECK(!contains(bootstrap[0], "split-brain-override"));

  stop_node(0); stop_node(1); configure(1, 1); start_node(1);
  wait_answer(1, "changed.example", "192.0.2.30");
  CHECK(contains(bootstrap[1], "cluster-role=primary"));
  CHECK(!contains(bootstrap[1], "cluster-peer="));
  CHECK(!contains(bootstrap[1], "split-brain-override"));
  stop_node(1); start_node(1); wait_answer(1, "changed.example", "192.0.2.30"); stop_node(1);
  for (i = 0; i < 2; i++)
    {
      char p[512]; unlink(bootstrap[i]); unlink(shared[i]); unlink(source[i]); unlink(logs[i]);
      snprintf(p, sizeof(p), "%s/state%d", dir, i); unlink(p);
      snprintf(p, sizeof(p), "%s/state%d.lock", dir, i); unlink(p);
      snprintf(p, sizeof(p), "%s/pid%d", dir, i); unlink(p);
    }
  CHECK(rmdir(dir) == 0);
  puts("daemon cluster tests passed: primary config, live A/AAAA, partition recovery, config restart, both overrides");
  return 0;
}
