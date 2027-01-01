// vscp-tcp-bench: load test for the VSCP TCP/IP link protocol (vscpd).
// P publishers send events with SEND, S subscribers get them with RCVLOOP;
// it prints the events sent and delivered per second, the latency (the
// event's data carries its send time) and, with -b, the server's CPU use.
//
//   vscp-tcp-bench -p port -u user -w password [-P pubs] [-S subs] [-s data bytes]
//                  [-d secs] [-r events/s per publisher, 0 = as fast as possible]
//                  [-W SEND commands in flight per publisher] [-b server pid (Linux)]
//                  [-R (subscribers stop reading: tests a slow client)]
//
// See docs/capacity.md.
//
// The MIT License (MIT) - Copyright © 2000-2027 Ake Hedman, the VSCP project
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int port = 9598, npub = 1, nsub = 1, dsize = 8, secs = 10, rate = 0, window = 50, bpid = 0, noread = 0;
static const char *user = "admin", *pass = "secret";
static atomic_int running = 1, measuring = 0, ready = 0;
static atomic_llong sent = 0, recvd = 0, errors = 0;
#define NB 64
static atomic_llong hist[NB];

static int64_t now_ns(void)
{
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (int64_t) t.tv_sec * 1000000000 + t.tv_nsec;
}

static double bucket_us(int i) { return __builtin_pow(2.0, i / 2.0); }

// Read lines until one starts with +OK or -OK (blocking); 0 on +OK
static int wait_ok(int fd)
{
  char buf[4096];
  size_t n = 0;
  for (;;) {
    ssize_t r = recv(fd, buf + n, sizeof buf - 1 - n, 0);
    if (r <= 0) return -1;
    n += (size_t) r;
    buf[n] = 0;
    char *p = buf;
    char *e;
    while ((e = strstr(p, "\r\n"))) {
      if (!strncmp(p, "+OK", 3)) return 0;
      if (!strncmp(p, "-OK", 3)) { fprintf(stderr, "server: %.*s\n", (int) (e - p), p); return -1; }
      p = e + 2;
    }
    memmove(buf, p, n - (size_t) (p - buf));
    n -= (size_t) (p - buf);
  }
}

static int login(void)
{
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a = { 0 };
  a.sin_family      = AF_INET;
  a.sin_port        = htons(port);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (connect(fd, (struct sockaddr *) &a, sizeof a)) { perror("connect"); exit(1); }
  int one = 1;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  char cmd[256];
  if (wait_ok(fd)) { fprintf(stderr, "no welcome\n"); exit(1); }
  snprintf(cmd, sizeof cmd, "USER %s\r\n", user);
  send(fd, cmd, strlen(cmd), 0);
  if (wait_ok(fd)) { fprintf(stderr, "USER failed\n"); exit(1); }
  snprintf(cmd, sizeof cmd, "PASS %s\r\n", pass);
  send(fd, cmd, strlen(cmd), 0);
  if (wait_ok(fd)) { fprintf(stderr, "PASS failed\n"); exit(1); }
  return fd;
}

// An event line: head,class,type,obid,datetime,timestamp,GUID,data...
// The first 8 data bytes are the send time.
static void on_line(const char *p, const char *e)
{
  if (e - p < 3 || p[0] == '+' || p[0] == '-') return;
  int field = 0;
  const char *q = p;
  while (q < e && field < 7) {
    if (*q == ',') field++;
    q++;
  }
  if (field < 7) return;
  if (!atomic_load(&measuring)) return;
  atomic_fetch_add(&recvd, 1);
  uint64_t ts = 0;
  for (int i = 0; i < 8 && q < e; i++) {
    char *end;
    unsigned long v = strtoul(q, &end, 0);
    ts |= (uint64_t) (v & 0xff) << (8 * i);
    q = end;
    while (q < e && (*q == ',' || *q == ' ')) q++;
  }
  double us = (now_ns() - (int64_t) ts) / 1000.0;
  int b = 0;
  while (b < NB - 1 && bucket_us(b + 1) <= us) b++;
  atomic_fetch_add(&hist[b], 1);
}

static void *sub_thread(void *arg)
{
  (void) arg;
  int fd = login();
  send(fd, "RCVLOOP\r\n", 9, 0);
  if (wait_ok(fd)) { fprintf(stderr, "RCVLOOP failed\n"); exit(1); }
  atomic_fetch_add(&ready, 1);
  static __thread char buf[1 << 16];
  size_t n = 0;
  while (atomic_load(&running)) {
    if (noread && atomic_load(&measuring)) { usleep(10000); continue; }
    struct pollfd pf = { fd, POLLIN, 0 };
    if (poll(&pf, 1, 100) <= 0) continue;
    ssize_t r = recv(fd, buf + n, sizeof buf - n, 0);
    if (r <= 0) break;
    n += (size_t) r;
    char *p = buf, *e;
    while ((e = memchr(p, '\n', n - (size_t) (p - buf)))) {
      on_line(p, e);
      p = e + 1;
    }
    memmove(buf, p, n - (size_t) (p - buf));
    n -= (size_t) (p - buf);
  }
  close(fd);
  return NULL;
}

static void *pub_thread(void *arg)
{
  (void) arg;
  int fd = login();
  char out[1 << 16];
  size_t outlen = 0;
  char in[8192];
  size_t inlen      = 0;
  int outstanding   = 0;
  int64_t next      = now_ns(), gap = rate ? 1000000000LL / rate : 0;
  while (atomic_load(&running)) {
    // Queue commands while the window and the rate allow
    while (outstanding < window && outlen < sizeof out - 4096) {
      if (rate) {
        if (now_ns() < next) break;
        next += gap;
      }
      int64_t ts = now_ns();
      int k = snprintf(out + outlen, sizeof out - outlen, "SEND 0,20,3,0,,0,-");
      for (int i = 0; i < dsize; i++) {
        unsigned v = i < 8 ? (unsigned) ((uint64_t) ts >> (8 * i)) & 0xff : (unsigned) i;
        k += snprintf(out + outlen + k, sizeof out - outlen - k, ",%u", v);
      }
      k += snprintf(out + outlen + k, sizeof out - outlen - k, "\r\n");
      outlen += (size_t) k;
      outstanding++;
      if (atomic_load(&measuring)) atomic_fetch_add(&sent, 1);
    }
    struct pollfd pf = { fd, POLLIN | (outlen ? POLLOUT : 0), 0 };
    int pr = poll(&pf, 1, rate ? 1 : 100);
    if (pr < 0) break;
    if (pf.revents & POLLOUT && outlen) {
      ssize_t w = send(fd, out, outlen, MSG_DONTWAIT);
      if (w > 0) {
        memmove(out, out + w, outlen - (size_t) w);
        outlen -= (size_t) w;
      }
    }
    if (pf.revents & POLLIN) {
      ssize_t r = recv(fd, in + inlen, sizeof in - inlen, MSG_DONTWAIT);
      if (r <= 0) break;
      inlen += (size_t) r;
      char *p = in, *e;
      while ((e = memchr(p, '\n', inlen - (size_t) (p - in)))) {
        if (!strncmp(p, "+OK", 3)) outstanding--;
        else if (!strncmp(p, "-OK", 3)) { outstanding--; atomic_fetch_add(&errors, 1); }
        p = e + 1;
      }
      memmove(in, p, inlen - (size_t) (p - in));
      inlen -= (size_t) (p - in);
    }
  }
  close(fd);
  return NULL;
}

static long cpu_ticks(int pid)
{
  if (!pid) return 0;
  char p[64], buf[1024];
  snprintf(p, sizeof p, "/proc/%d/stat", pid);
  FILE *f = fopen(p, "r");
  if (!f) return 0;
  size_t n = fread(buf, 1, sizeof buf - 1, f);
  fclose(f);
  buf[n] = 0;
  char *s = strrchr(buf, ')');
  long ut = 0, st = 0;
  sscanf(s + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %ld %ld", &ut, &st);
  return ut + st;
}

static long rss_kb(int pid)
{
  if (!pid) return 0;
  char p[64], line[256];
  snprintf(p, sizeof p, "/proc/%d/status", pid);
  FILE *f = fopen(p, "r");
  long kb = 0;
  if (!f) return 0;
  while (fgets(line, sizeof line, f))
    if (!strncmp(line, "VmRSS:", 6)) kb = atol(line + 6);
  fclose(f);
  return kb;
}

int main(int argc, char **argv)
{
  int c;
  while ((c = getopt(argc, argv, "p:u:w:P:S:s:d:r:W:b:R")) != -1) switch (c) {
      case 'p': port = atoi(optarg); break;
      case 'u': user = optarg; break;
      case 'w': pass = optarg; break;
      case 'P': npub = atoi(optarg); break;
      case 'S': nsub = atoi(optarg); break;
      case 's': dsize = atoi(optarg); break;
      case 'd': secs = atoi(optarg); break;
      case 'r': rate = atoi(optarg); break;
      case 'W': window = atoi(optarg); break;
      case 'b': bpid = atoi(optarg); break;
      case 'R': noread = 1; break;
      default: return 2;
    }
  if (dsize < 8) dsize = 8;
  pthread_t th[4096];
  int nt = 0;
  for (long i = 0; i < nsub; i++) pthread_create(&th[nt++], NULL, sub_thread, (void *) i);
  for (int i = 0; i < 200 && atomic_load(&ready) < nsub; i++) usleep(50000);
  if (atomic_load(&ready) < nsub) { fprintf(stderr, "subscribers not ready\n"); return 1; }
  for (long i = 0; i < npub; i++) pthread_create(&th[nt++], NULL, pub_thread, (void *) i);
  sleep(2);
  long t0     = cpu_ticks(bpid);
  int64_t s0  = now_ns();
  atomic_store(&measuring, 1);
  long maxrss = 0;
  for (int i = 0; i < secs * 10; i++) {
    usleep(100000);
    long r = rss_kb(bpid);
    if (r > maxrss) maxrss = r;
  }
  atomic_store(&measuring, 0);
  double el = (now_ns() - s0) / 1e9;
  long t1   = cpu_ticks(bpid);
  usleep(300000);
  atomic_store(&running, 0);
  for (int i = 0; i < nt; i++) pthread_join(th[i], NULL);
  long long tot = 0;
  for (int i = 0; i < NB; i++) tot += hist[i];
  double p50 = 0, p99 = 0;
  long long acc = 0;
  for (int i = 0; i < NB; i++) {
    acc += hist[i];
    if (!p50 && acc >= tot * 0.50) p50 = bucket_us(i + 1);
    if (!p99 && acc >= tot * 0.99) p99 = bucket_us(i + 1);
  }
  double cpu = bpid ? (t1 - t0) / (double) sysconf(_SC_CLK_TCK) / el * 100 : -1;
  printf("pubs=%d subs=%d data=%d rate=%d sent/s=%.0f delivered/s=%.0f errors=%lld p50<%.0fus p99<%.0fus servercpu=%.0f%% rss=%ldMB\n",
         npub, nsub, dsize, rate, sent / el, recvd / el, (long long) errors, p50, p99, cpu, maxrss / 1024);
  return 0;
}
