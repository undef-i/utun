#define _GNU_SOURCE
#include "aegis256.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/virtio_net.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#ifndef IFF_VNET_HDR
#define IFF_VNET_HDR 0x4000
#endif
#ifndef TUNSETOFFLOAD
#define TUNSETOFFLOAD _IOW ('T', 208, unsigned int)
#endif
#ifndef TUN_F_CSUM
#define TUN_F_CSUM 0x01
#define TUN_F_TSO4 0x02
#define TUN_F_TSO6 0x04
#define TUN_F_TSO_ECN 0x08
#define TUN_F_USO4 0x20
#define TUN_F_USO6 0x40
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#ifndef VIRTIO_NET_HDR_GSO_UDP_L4
#define VIRTIO_NET_HDR_GSO_UDP_L4 5
#endif
#define PKT_MAX 65535U
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
static ssize_t tun_write_gso (int, bool, uint8_t *, size_t, uint16_t);
enum
{
  TUN_VNET_HDR_LEN = 10U,
  TUN_GSO_MAX_SEGMENTS = 128U
};

#define OVH 28
#define PT_MAX 65535
#define CAND_TTL 3

static void
die (const char *m)
{
  fprintf (stderr, "utun: %s\n", m);
  exit (1);
}
static void
dief (const char *f, const char *k)
{
  fprintf (stderr, "utun: %s: %s\n", f, k);
  exit (1);
}

struct addr
{
  int fam;
  uint8_t ip[16];
  int plen;
};
static struct
{
  uint8_t psk[32];
  long port;
  char tun[IFNAMSIZ];
  struct addr addr[16];
  int naddr;
  long underlay;
  int peer_fam;
  uint8_t peer_ip[16];
  long peer_port;
  struct sockaddr_storage peer_ss;
  socklen_t peer_slen;
  long keepalive;
  int icmp;
  unsigned seen;
} C;
enum
{
  S_PSK = 1,
  S_PORT = 2,
  S_TUN = 4,
  S_UNDER = 8,
  S_PEER = 16,
  S_KA = 32,
  S_TRANS = 64
};

static char *
trim (char *s)
{
  while (isspace ((unsigned char)*s))
    s++;
  char *e = s + strlen (s);
  while (e > s && isspace ((unsigned char)e[-1]))
    *--e = 0;
  return s;
}
static long
plong (const char *f, const char *v)
{
  char *e;
  errno = 0;
  long x = strtol (v, &e, 10);
  if (errno || e == v || *e)
    dief (f, "not a number");
  return x;
}
static int
hexv (int c)
{
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}
static void
parse_psk (const char *v)
{
  if (strlen (v) != 64)
    dief ("Psk", "must be 64 hex chars");
  for (int i = 0; i < 32; i++)
    {
      int a = hexv (v[2 * i]), b = hexv (v[2 * i + 1]);
      if (a < 0 || b < 0)
        dief ("Psk", "must be 64 hex chars");
      C.psk[i] = (uint8_t)(a << 4 | b);
    }
}
static void
parse_addr (const char *v)
{
  if (C.naddr >= 16)
    dief ("Address", "too many");
  char buf[128];
  if (strlen (v) >= sizeof buf)
    dief ("Address", "too long");
  strcpy (buf, v);
  char *sl = strchr (buf, '/');
  if (!sl)
    dief ("Address", "missing prefix length");
  *sl = 0;
  struct addr *a = &C.addr[C.naddr];
  a->plen = (int)plong ("Address", sl + 1);
  if (strchr (buf, ':'))
    {
      a->fam = AF_INET6;
      if (a->plen < 0 || a->plen > 128)
        dief ("Address", "bad prefix length");
    }
  else
    {
      a->fam = AF_INET;
      if (a->plen < 0 || a->plen > 32)
        dief ("Address", "bad prefix length");
    }
  if (inet_pton (a->fam, buf, a->ip) != 1)
    dief ("Address", "bad address");
  C.naddr++;
}
static void
parse_peer (const char *v)
{
  char buf[128];
  if (strlen (v) >= sizeof buf)
    dief ("Peer", "too long");
  strcpy (buf, v);
  char *port;
  if (buf[0] == '[')
    {
      char *rb = strchr (buf, ']');
      if (!rb || (rb[1] && rb[1] != ':'))
        dief ("Peer", "want [ip] or [ip]:port");
      *rb = 0;
      C.peer_fam = AF_INET6;
      if (inet_pton (AF_INET6, buf + 1, C.peer_ip) != 1)
        dief ("Peer", "bad address");
      port = rb[1] ? rb + 2 : NULL;
    }
  else
    {
      char *lc = strrchr (buf, ':');
      if (lc)
        *lc = 0;
      C.peer_fam = AF_INET;
      if (inet_pton (AF_INET, buf, C.peer_ip) != 1)
        dief ("Peer", "bad address");
      port = lc ? lc + 1 : NULL;
    }
  C.peer_port = port ? plong ("Peer", port) : 0;
  if (C.peer_port < 0 || C.peer_port > 65535)
    dief ("Peer", "bad port");
  if (C.peer_fam == AF_INET6)
    {
      struct sockaddr_in6 *s = (struct sockaddr_in6 *)&C.peer_ss;
      s->sin6_family = AF_INET6;
      s->sin6_port = htons ((uint16_t)C.peer_port);
      memcpy (&s->sin6_addr, C.peer_ip, 16);
      C.peer_slen = sizeof *s;
    }
  else
    {
      struct sockaddr_in *s = (struct sockaddr_in *)&C.peer_ss;
      s->sin_family = AF_INET;
      s->sin_port = htons ((uint16_t)C.peer_port);
      memcpy (&s->sin_addr, C.peer_ip, 4);
      C.peer_slen = sizeof *s;
    }
}
static void
scalar (unsigned bit, const char *k)
{
  if (C.seen & bit)
    dief (k, "duplicate");
  C.seen |= bit;
}
static void
load_cfg (const char *path)
{
  struct stat st;
  if (stat (path, &st) < 0)
    {
      fprintf (stderr, "utun: %s: %s\n", path, strerror (errno));
      exit (1);
    }
  if (st.st_mode & 0077)
    die ("config permissions too open, want 0600");
  FILE *f = fopen (path, "r");
  if (!f)
    {
      fprintf (stderr, "utun: %s: %s\n", path, strerror (errno));
      exit (1);
    }
  char line[512];
  while (fgets (line, sizeof line, f))
    {
      char *s = trim (line);
      if (!*s || *s == '#')
        continue;
      if (*s == '[')
        die ("section headers not allowed");
      char *eq = strchr (s, '=');
      if (!eq)
        die ("want Key = Value");
      *eq = 0;
      char *k = trim (s), *v = trim (eq + 1);
      if (!strcmp (k, "Psk"))
        {
          scalar (S_PSK, k);
          parse_psk (v);
        }
      else if (!strcmp (k, "ListenPort"))
        {
          scalar (S_PORT, k);
          C.port = plong (k, v);
        }
      else if (!strcmp (k, "TunName"))
        {
          scalar (S_TUN, k);
          if (!*v || strlen (v) >= IFNAMSIZ)
            dief (k, "bad name");
          for (const char *p = v; *p; p++)
            if (!isalnum ((unsigned char)*p) && *p != '_' && *p != '-'
                && *p != '.')
              dief (k, "bad name");
          strcpy (C.tun, v);
        }
      else if (!strcmp (k, "Address"))
        parse_addr (v);
      else if (!strcmp (k, "UnderlayMTU"))
        {
          scalar (S_UNDER, k);
          C.underlay = plong (k, v);
        }
      else if (!strcmp (k, "Peer"))
        {
          scalar (S_PEER, k);
          parse_peer (v);
        }
      else if (!strcmp (k, "Transport"))
        {
          scalar (S_TRANS, k);
          if (!strcmp (v, "icmp"))
            C.icmp = 1;
          else if (strcmp (v, "udp"))
            dief (k, "want udp or icmp");
        }
      else if (!strcmp (k, "Keepalive"))
        {
          scalar (S_KA, k);
          C.keepalive = plong (k, v);
        }
      else
        dief (k, "unknown key");
    }
  fclose (f);
  if (!(C.seen & S_PSK))
    dief ("Psk", "missing");
  if (!C.icmp && !(C.seen & S_PORT) && !(C.seen & S_PEER))
    dief ("ListenPort", "missing");
  if ((C.seen & S_PORT) && C.icmp)
    dief ("ListenPort", "not for icmp");
  if (C.port < 0 || C.port > 65535)
    dief ("ListenPort", "bad port");
  if (!(C.seen & S_TUN))
    dief ("TunName", "missing");
  if (!C.naddr)
    dief ("Address", "missing");
  if (!(C.seen & S_UNDER))
    dief ("UnderlayMTU", "missing");
  if (!(C.seen & S_KA))
    dief ("Keepalive", "missing");
  if (C.keepalive < 0)
    dief ("Keepalive", "negative");
  if ((C.seen & S_PEER) && C.icmp && C.peer_port)
    dief ("Peer", "no port for icmp");
  if ((C.seen & S_PEER) && !C.icmp && !C.peer_port)
    dief ("Peer", "want ip:port");
}

static int nl_fd;
static int
nl_talk (struct nlmsghdr *n)
{
  if (send (nl_fd, n, n->nlmsg_len, 0) < 0)
    return -1;
  char buf[4096];
  for (;;)
    {
      ssize_t r = recv (nl_fd, buf, sizeof buf, 0);
      if (r < 0)
        return -1;
      for (struct nlmsghdr *m = (struct nlmsghdr *)buf;
           NLMSG_OK (m, (unsigned)r); m = NLMSG_NEXT (m, r))
        {
          if (m->nlmsg_type == NLMSG_DONE)
            return 0;
          if (m->nlmsg_type == NLMSG_ERROR)
            {
              struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA (m);
              if (e->error)
                {
                  errno = -e->error;
                  return -1;
                }
              return 0;
            }
        }
    }
}
struct nlreq
{
  struct nlmsghdr n;
  union
  {
    struct ifinfomsg i;
    struct ifaddrmsg a;
  } u;
  char buf[256];
};
static void
nl_addattr (struct nlmsghdr *n, int type, const void *data, int len)
{
  struct rtattr *a = (struct rtattr *)((char *)n + NLMSG_ALIGN (n->nlmsg_len));
  a->rta_type = (unsigned short)type;
  a->rta_len = (unsigned short)(RTA_LENGTH (len));
  if (len)
    memcpy (RTA_DATA (a), data, (size_t)len);
  n->nlmsg_len = NLMSG_ALIGN (n->nlmsg_len) + RTA_ALIGN (a->rta_len);
}
static void
set_mtu_up (int idx, int mtu)
{
  struct nlreq r;
  memset (&r, 0, sizeof r);
  r.n.nlmsg_len = NLMSG_LENGTH (sizeof (struct ifinfomsg));
  r.n.nlmsg_type = RTM_NEWLINK;
  r.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  r.u.i.ifi_family = AF_UNSPEC;
  r.u.i.ifi_index = idx;
  r.u.i.ifi_flags = IFF_UP;
  r.u.i.ifi_change = IFF_UP;
  nl_addattr (&r.n, IFLA_MTU, &mtu, 4);
  if (nl_talk (&r.n) < 0)
    die ("set mtu/up failed");
}
static void
add_addr (int idx, const struct addr *a)
{
  struct nlreq r;
  memset (&r, 0, sizeof r);
  r.n.nlmsg_len = NLMSG_LENGTH (sizeof (struct ifaddrmsg));
  r.n.nlmsg_type = RTM_NEWADDR;
  r.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
  r.u.a.ifa_family = (unsigned char)a->fam;
  r.u.a.ifa_prefixlen = (unsigned char)a->plen;
  r.u.a.ifa_index = (unsigned)idx;
  int len = a->fam == AF_INET6 ? 16 : 4;
  nl_addattr (&r.n, IFA_LOCAL, a->ip, len);
  nl_addattr (&r.n, IFA_ADDRESS, a->ip, len);
  if (nl_talk (&r.n) < 0)
    die ("add address failed");
}
static void
sysctlv (const char *name, const char *leaf, const char *val)
{
  char path[256];
  snprintf (path, sizeof path, "/proc/sys/net/ipv6/conf/%s/%s", name, leaf);
  int fd = open (path, O_WRONLY);
  if (fd < 0)
    {
      if (errno == ENOENT)
        return;
      die ("sysctl open failed");
    }
  if (write (fd, val, strlen (val)) != (ssize_t)strlen (val))
    die ("sysctl write failed");
  close (fd);
}
static int vnet_ok;
static int
open_tun (int mtu)
{
  int fd = open ("/dev/net/tun", O_RDWR);
  if (fd < 0)
    die ("open /dev/net/tun failed");
  struct ifreq ifr;
  memset (&ifr, 0, sizeof ifr);
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR;
  strcpy (ifr.ifr_name, C.tun);
  if (ioctl (fd, TUNSETIFF, &ifr) < 0)
    {
      memset (&ifr, 0, sizeof ifr);
      ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
      strcpy (ifr.ifr_name, C.tun);
      if (ioctl (fd, TUNSETIFF, &ifr) < 0)
        die ("TUNSETIFF failed");
    }
  else
    {
      unsigned off = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;
      if (ioctl (fd, TUNSETOFFLOAD, off) == 0)
        {
          vnet_ok = 1;
          ioctl (fd, TUNSETOFFLOAD, off | TUN_F_USO4 | TUN_F_USO6);
        }
    }
  sysctlv (C.tun, "use_tempaddr", "0\n");
  sysctlv (C.tun, "autoconf", "0\n");
  sysctlv (C.tun, "accept_ra", "0\n");
  sysctlv (C.tun, "addr_gen_mode", "1\n");
  nl_fd = socket (AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
  if (nl_fd < 0)
    die ("netlink socket failed");
  int idx = (int)if_nametoindex (C.tun);
  if (!idx)
    die ("if_nametoindex failed");
  set_mtu_up (idx, mtu);
  for (int i = 0; i < C.naddr; i++)
    add_addr (idx, &C.addr[i]);
  close (nl_fd);
  return fd;
}

static uint32_t my_index, peer_index;
static int idx_known;
static _Atomic uint64_t tx_counter;
static uint64_t tx_base_sec;
static _Atomic uint64_t tx_now_sec;
static uint64_t
next_pktnum (void)
{
  uint64_t c
      = atomic_fetch_add_explicit (&tx_counter, 1, memory_order_relaxed);
  uint64_t now = atomic_load_explicit (&tx_now_sec, memory_order_relaxed);
  uint64_t sec = tx_base_sec + (c >> 32);
  if (now > sec)
    sec = now;
  return (sec << 32) | (uint32_t)c;
}
#define WSECS 64
#define WBITS 8192
static struct wslot_t
{
  uint64_t sec;
  uint32_t top;
  uint8_t bmp[WBITS / 8];
  int used;
} wslot[WSECS];
static uint64_t wmax;
static int
win_check (uint64_t sec, uint32_t seq)
{
  if (wmax && sec + WSECS <= wmax)
    return -1;
  const struct wslot_t *s = &wslot[sec & (WSECS - 1)];
  if (!s->used || s->sec != sec)
    return 0;
  if (seq > s->top)
    return 0;
  if (s->top - seq >= WBITS)
    return -1;
  uint32_t b = seq & (WBITS - 1);
  return s->bmp[b >> 3] & (1u << (b & 7)) ? -1 : 0;
}
static void
win_reset (void)
{
  memset (wslot, 0, sizeof wslot);
  wmax = 0;
}
static void
win_commit (uint64_t sec, uint32_t seq)
{
  if (sec > wmax)
    wmax = sec;
  struct wslot_t *s = &wslot[sec & (WSECS - 1)];
  if (!s->used || s->sec != sec)
    {
      s->sec = sec;
      s->used = 1;
      s->top = seq;
      memset (s->bmp, 0, sizeof s->bmp);
    }
  else if (seq > s->top)
    {
      uint32_t gap = seq - s->top;
      if (gap >= WBITS)
        memset (s->bmp, 0, sizeof s->bmp);
      else
        {
          uint32_t q = s->top + 1;
          while (q < seq && (q & 7))
            {
              uint32_t b = q & (WBITS - 1);
              s->bmp[b >> 3] &= (uint8_t)~(1u << (b & 7));
              q++;
            }
          while (q + 8 <= seq)
            {
              s->bmp[(q & (WBITS - 1)) >> 3] = 0;
              q += 8;
            }
          for (; q < seq; q++)
            {
              uint32_t b = q & (WBITS - 1);
              s->bmp[b >> 3] &= (uint8_t)~(1u << (b & 7));
            }
        }
      s->top = seq;
    }
  uint32_t b = seq & (WBITS - 1);
  s->bmp[b >> 3] |= (uint8_t)(1u << (b & 7));
}

static uint16_t
csum (const uint8_t *buf, size_t len, uint32_t sum)
{
  while (len > 1)
    {
      sum += ((uint32_t)buf[0] << 8) | buf[1];
      buf += 2;
      len -= 2;
    }
  if (len)
    sum += (uint32_t)buf[0] << 8;
  while (sum >> 16)
    sum = (sum & 0xffffU) + (sum >> 16);
  return (uint16_t)sum;
}
static uint32_t
pseudo_csum (uint8_t proto, const uint8_t *src, const uint8_t *dst,
             size_t addr_len, uint16_t len)
{
  uint8_t tail[8] = { 0 };
  uint32_t sum = csum (src, addr_len, 0);
  sum = csum (dst, addr_len, sum);
  if (addr_len == 4)
    {
      tail[1] = proto;
      tail[2] = (uint8_t)(len >> 8);
      tail[3] = (uint8_t)len;
      return csum (tail, 4, sum);
    }
  tail[2] = (uint8_t)(len >> 8);
  tail[3] = (uint8_t)len;
  tail[7] = proto;
  return csum (tail, 8, sum);
}
static uint32_t
get32 (const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | p[3];
}
static bool
gro_ip_headers_match (const uint8_t *a, const uint8_t *b, bool v6)
{
  if (v6)
    return a[0] == b[0] && (a[1] >> 4) == (b[1] >> 4) && a[7] == b[7];
  return a[1] == b[1] && (a[6] >> 5) == (b[6] >> 5) && a[8] == b[8];
}

static bool
gro_ipv4_unfragmented (const uint8_t *p)
{
  return !(p[6] & 0x3fU) && !p[7];
}

static bool
gro_checksum_valid (const uint8_t *pkt, size_t len, size_t ip_len, bool v6,
                    uint8_t proto)
{
  size_t addr_at = v6 ? 8U : 12U;
  size_t addr_len = v6 ? 16U : 4U;
  uint16_t transport_len;
  uint32_t sum;
  if (len < ip_len || len - ip_len > UINT16_MAX)
    return false;
  transport_len = (uint16_t)(len - ip_len);
  sum = pseudo_csum (proto, pkt + addr_at, pkt + addr_at + addr_len, addr_len,
                     transport_len);
  return csum (pkt + ip_len, transport_len, sum) == UINT16_MAX;
}

static bool
gro_packet_valid (const uint8_t *pkt, size_t len, bool v6, uint8_t proto,
                  size_t *ip_len, size_t *transport_len, bool check_checksum)
{
  size_t ihl = v6 ? 40U : (size_t)(pkt[0] & 15U) * 4U;
  size_t thl;
  if (len > UINT16_MAX || len < ihl + (proto == IPPROTO_TCP ? 20U : 8U)
      || (!v6 && ihl != 20U)
      || (v6 && (((size_t)pkt[4] << 8 | pkt[5]) != len - ihl))
      || (!v6
          && (((size_t)pkt[2] << 8 | pkt[3]) != len
              || !gro_ipv4_unfragmented (pkt)))
      || pkt[v6 ? 6 : 9] != proto)
    return false;
  thl = proto == IPPROTO_TCP ? (size_t)(pkt[ihl + 12] >> 4) * 4U : 8U;
  if (thl < (proto == IPPROTO_TCP ? 20U : 8U) || thl > 60U || ihl + thl >= len
      || (check_checksum && !gro_checksum_valid (pkt, len, ihl, v6, proto)))
    return false;
  *ip_len = ihl;
  *transport_len = thl;
  return true;
}

int
tun_gro_tcp (uint8_t *first, size_t *first_len, uint16_t *gso_size,
             uint16_t *merged_count, const uint8_t *next, size_t next_len)
{
  size_t ip_len, tcp_len, next_ip_len, next_tcp_len, first_payload,
      next_payload, merged;
  bool v6;
  uint8_t proto;

  uint8_t first_flags, next_flags, final_flags;
  if (!first || !first_len || !gso_size || !merged_count || !next
      || *first_len < 40 || next_len < 40 || *first_len > UINT16_MAX
      || next_len > UINT16_MAX)
    return 0;
  v6 = (first[0] >> 4) == 6;
  if ((next[0] >> 4) != (first[0] >> 4))
    return 0;
  ip_len = v6 ? 40U : (size_t)(first[0] & 15U) * 4U;
  proto = IPPROTO_TCP;
  if (!gro_packet_valid (first, *first_len, v6, proto, &ip_len, &tcp_len,
                         false)
      || !gro_packet_valid (next, next_len, v6, proto, &next_ip_len,
                            &next_tcp_len, false)
      || ip_len != next_ip_len)
    return 0;
  if (tcp_len != next_tcp_len)
    return 0;
  if (memcmp (first + (v6 ? 8 : 12), next + (v6 ? 8 : 12), v6 ? 32 : 8)
      || memcmp (first + ip_len, next + ip_len, 4)
      || memcmp (first + ip_len + 8, next + ip_len + 8, 4)
      || !gro_ip_headers_match (first, next, v6)
      || (tcp_len > 20
          && memcmp (first + ip_len + 20, next + ip_len + 20, tcp_len - 20)))
    return 0;
  first_flags = first[ip_len + 13];
  next_flags = next[ip_len + 13];
  final_flags = next_flags;
  if ((first_flags != 0x10U && first_flags != 0x18U)
      || (next_flags != 0x10U && next_flags != 0x18U))
    return 0;
  first_payload = *first_len - ip_len - tcp_len;
  next_payload = next_len - ip_len - tcp_len;
  if (!*gso_size)
    *gso_size = (uint16_t)first_payload;
  if (!first_payload || !next_payload || *first_len + next_payload > PKT_MAX)
    return 0;
  if (get32 (first + ip_len + 4) + (uint32_t)first_payload
      == get32 (next + ip_len + 4))
    {
      if (next_payload > *gso_size || first_payload % *gso_size
          || (first_flags & 0x08U))
        return 0;
    }
  else if (get32 (next + ip_len + 4) + (uint32_t)next_payload
           == get32 (first + ip_len + 4))
    {
      uint8_t header[100];
      if ((next_flags & 0x08U) || next_payload < *gso_size
          || (next_payload > *gso_size && *merged_count))
        return 0;
      memcpy (header, next, ip_len + tcp_len);
      memmove (first + ip_len + tcp_len + next_payload,
               first + ip_len + tcp_len, first_payload);
      memcpy (first + ip_len + tcp_len, next + ip_len + tcp_len, next_payload);
      memcpy (first, header, ip_len + tcp_len);
      merged = *first_len + next_payload;
      final_flags = first_flags;
      if (next_payload > *gso_size)
        *gso_size = (uint16_t)next_payload;
      goto account;
    }
  else
    return 0;
  merged = *first_len + next_payload;
  memcpy (first + *first_len, next + ip_len + tcp_len, next_payload);
account:
  if (v6)
    {
      uint16_t payload = (uint16_t)(merged - ip_len);
      first[4] = (uint8_t)(payload >> 8);
      first[5] = (uint8_t)payload;
    }
  else
    {
      first[2] = (uint8_t)(merged >> 8);
      first[3] = (uint8_t)merged;
      first[10] = first[11] = 0;
      uint16_t ipcsum = (uint16_t)~csum (first, ip_len, 0);
      first[10] = (uint8_t)(ipcsum >> 8);
      first[11] = (uint8_t)ipcsum;
    }
  first[ip_len + 13] = final_flags;
  *first_len = merged;
  (*merged_count)++;
  return *gso_size;
}

int
tun_gro_udp (uint8_t *first, size_t *first_len, uint16_t *gso_size,
             uint16_t *merged_count, const uint8_t *next, size_t next_len)
{
  size_t ip_len, udp_len, next_ip_len, next_udp_len, first_payload,
      next_payload, merged;
  bool v6;

  if (!first || !first_len || !gso_size || !merged_count || !next
      || *first_len < 28 || next_len < 28 || *first_len > UINT16_MAX
      || next_len > UINT16_MAX)
    return 0;
  v6 = (first[0] >> 4) == 6;
  if ((next[0] >> 4) != (first[0] >> 4))
    return 0;
  ip_len = v6 ? 40U : (size_t)(first[0] & 15U) * 4U;
  if (!gro_packet_valid (first, *first_len, v6, IPPROTO_UDP, &ip_len, &udp_len,
                         false)
      || !gro_packet_valid (next, next_len, v6, IPPROTO_UDP, &next_ip_len,
                            &next_udp_len, false)
      || udp_len != 8U || next_udp_len != 8U || ip_len != next_ip_len
      || memcmp (first + (v6 ? 8 : 12), next + (v6 ? 8 : 12), v6 ? 32 : 8)
      || memcmp (first + ip_len, next + ip_len, 4)
      || !gro_ip_headers_match (first, next, v6))
    return 0;
  first_payload = *first_len - ip_len - 8U;
  next_payload = next_len - ip_len - 8U;
  if (!*gso_size)
    *gso_size = (uint16_t)first_payload;
  if (!first_payload || !next_payload || next_payload > *gso_size
      || first_payload % *gso_size || *first_len + next_payload > PKT_MAX)
    return 0;
  merged = *first_len + next_payload;
  memcpy (first + *first_len, next + ip_len + 8U, next_payload);
  if (v6)
    {
      uint16_t payload = (uint16_t)(merged - ip_len);
      first[4] = (uint8_t)(payload >> 8);
      first[5] = (uint8_t)payload;
    }
  else
    {
      first[2] = (uint8_t)(merged >> 8);
      first[3] = (uint8_t)merged;
      first[10] = first[11] = 0;
      uint16_t ipcsum = (uint16_t)~csum (first, ip_len, 0);
      first[10] = (uint8_t)(ipcsum >> 8);
      first[11] = (uint8_t)ipcsum;
    }
  uint16_t udp_total_len = (uint16_t)(merged - ip_len);
  first[ip_len + 4] = (uint8_t)(udp_total_len >> 8);
  first[ip_len + 5] = (uint8_t)udp_total_len;
  *first_len = merged;
  (*merged_count)++;
  return *gso_size;
}

bool
tun_gro_udp_flow (const uint8_t *first, size_t first_len, const uint8_t *next,
                  size_t next_len)
{
  bool v6;
  size_t ip_len, next_ip_len;
  size_t udp_len, next_udp_len;
  if (!first || !next || first_len < 28U || next_len < 28U)
    return false;
  v6 = (first[0] >> 4) == 6;
  if ((next[0] >> 4) != (first[0] >> 4)
      || !gro_packet_valid (first, first_len, v6, IPPROTO_UDP, &ip_len,
                            &udp_len, false)
      || !gro_packet_valid (next, next_len, v6, IPPROTO_UDP, &next_ip_len,
                            &next_udp_len, false)
      || udp_len != 8U || next_udp_len != 8U || ip_len != next_ip_len)
    return false;
  return !memcmp (first + (v6 ? 8 : 12), next + (v6 ? 8 : 12), v6 ? 32 : 8)
         && !memcmp (first + ip_len, next + ip_len, 4);
}

ssize_t
tun_write (int fd, bool vnet, uint8_t *buf, size_t len)
{
  return tun_write_gso (fd, vnet, buf, len, 0);
}

ssize_t
tun_write_gso (int fd, bool vnet, uint8_t *buf, size_t len, uint16_t gso_size)
{
  ssize_t n;
  uint8_t hdr[TUN_VNET_HDR_LEN] = { 0 };
  struct virtio_net_hdr *v = (void *)hdr;
  if (vnet && gso_size)
    {
      bool v6;
      size_t ip_len;
      uint8_t proto;
      size_t transport_len;
      if (!buf || !len || len > UINT16_MAX)
        {
          errno = EINVAL;
          return -1;
        }
      v6 = (buf[0] >> 4) == 6;
      ip_len = v6 ? 40U : (size_t)(buf[0] & 15U) * 4U;
      if ((v6 && len < 40U) || (!v6 && ((buf[0] >> 4) != 4 || ip_len < 20U))
          || ip_len > len)
        {
          errno = EINVAL;
          return -1;
        }
      proto = buf[v6 ? 6 : 9];
      if (proto == IPPROTO_TCP)
        {
          if (ip_len + 20U > len)
            {
              errno = EINVAL;
              return -1;
            }
          transport_len = (size_t)(buf[ip_len + 12] >> 4) * 4U;
          if (transport_len < 20U || transport_len > 60U)
            {
              errno = EINVAL;
              return -1;
            }
          v->gso_type
              = v6 ? VIRTIO_NET_HDR_GSO_TCPV6 : VIRTIO_NET_HDR_GSO_TCPV4;
          v->csum_offset = 16;
        }
      else if (proto == IPPROTO_UDP)
        {
          transport_len = 8;
          v->gso_type = VIRTIO_NET_HDR_GSO_UDP_L4;
          v->csum_offset = 6;
        }
      else
        {
          errno = EINVAL;
          return -1;
        }
      if (ip_len + transport_len > len)
        {
          errno = EINVAL;
          return -1;
        }
      if (gso_size > len - ip_len - transport_len)
        {
          errno = EINVAL;
          return -1;
        }
      v->flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
      v->hdr_len = (uint16_t)(ip_len + transport_len);
      v->gso_size = gso_size;
      v->csum_start = (uint16_t)ip_len;
      size_t addr_len = v6 ? 16U : 4U;
      size_t addr_at = v6 ? 8U : 12U;
      uint16_t plen
          = (uint16_t)(proto == IPPROTO_UDP ? transport_len + gso_size
                                            : len - ip_len);
      uint16_t pseudo
          = csum (NULL, 0,
                  pseudo_csum (proto, buf + addr_at, buf + addr_at + addr_len,
                               addr_len, plen));
      buf[ip_len + v->csum_offset] = (uint8_t)(pseudo >> 8);
      buf[ip_len + v->csum_offset + 1U] = (uint8_t)pseudo;
    }
  struct iovec iov[2] = {
    { .iov_base = hdr, .iov_len = vnet ? sizeof (hdr) : 0 },
    { .iov_base = (void *)buf, .iov_len = len },
  };
  do
    n = writev (fd, iov + (vnet ? 0 : 1), vnet ? 2 : 1);
  while (n < 0 && errno == EINTR);
  return n < 0 ? n : n - (vnet ? (ssize_t)sizeof (hdr) : 0);
}

#define BATCH 128
#define RXBATCH 64
static int ufd, ufd6 = -1, tfd;
static size_t frame_max, tun_mtu;
static pthread_mutex_t state_mu = PTHREAD_MUTEX_INITIALIZER;
static int ep_known;
static struct sockaddr_storage ep_ss;
static socklen_t ep_len;
static uint64_t ep_num;
static int cand_known;
static struct sockaddr_storage cand_ss;
static socklen_t cand_len;
static uint32_t cand_index;
static uint64_t cand_nonce;
static time_t cand_deadline;
static _Atomic long ka_deadline;

static void
seal_into (uint8_t *s, int ctrl, int partial_csum, const uint8_t *hdr,
           size_t hdr_len, const uint8_t *payload, size_t payload_len)
{
  uint64_t num = next_pktnum ();
  uint32_t idx
      = my_index | (ctrl ? 0x80000000u : 0) | (partial_csum ? 0x40000000u : 0);
  for (int i = 0; i < 4; i++)
    s[i] = (uint8_t)(idx >> (8 * i));
  for (int i = 0; i < 8; i++)
    s[4 + i] = (uint8_t)(num >> (8 * i));
  if (hdr_len)
    memcpy (s + 12, hdr, hdr_len);
  if (payload_len)
    memcpy (s + 12 + hdr_len, payload, payload_len);
}
static void
seal_now (uint8_t *s, size_t pt_len)
{
  uint8_t nonce[32] = { 0 };
  memcpy (nonce, s, 12);
  uint8_t mac[32];
  ag256_enc (s + 12, mac, s + 12, pt_len, s, 12, nonce, C.psk);
  memcpy (s + 12 + pt_len, mac, 16);
}
static void
seal_frame (uint8_t *s, const uint8_t *body, size_t body_len)
{
  seal_into (s, 1, 0, body, body_len, NULL, 0);
  seal_now (s, body_len);
}
static uint64_t
rand64 (void)
{
  uint64_t x = 0;
  if (getrandom (&x, sizeof x, 0) != (ssize_t)sizeof x)
    die ("getrandom failed");
  return x;
}

static _Atomic unsigned icmp_seq;
static void
icmp_hdr (const struct sockaddr_storage *dst, uint8_t hdr[8],
          const uint8_t *payload, size_t len)
{
  int v6 = dst->ss_family == AF_INET6;
  int client = (C.seen & S_PEER) != 0;
  static uint16_t my_id;
  if (!my_id)
    my_id = (uint16_t)rand64 ();
  uint16_t id = my_id;
  if (!client)
    id = ntohs (v6 ? ((const struct sockaddr_in6 *)dst)->sin6_port
                   : ((const struct sockaddr_in *)dst)->sin_port);
  memset (hdr, 0, 8);
  hdr[0] = (uint8_t)(v6 ? (client ? 128 : 129) : (client ? 8 : 0));
  hdr[4] = (uint8_t)(id >> 8);
  hdr[5] = (uint8_t)id;
  unsigned seq = atomic_fetch_add (&icmp_seq, 1);
  hdr[6] = (uint8_t)(seq >> 8);
  hdr[7] = (uint8_t)seq;
(void)payload;
  (void)len;
}
static int
icmp_send (const struct sockaddr_storage *dst, socklen_t dl,
           const uint8_t *payload, size_t len)
{
  uint8_t hdr[8];
  icmp_hdr (dst, hdr, payload, len);
  struct iovec iov[2] = { { hdr, 8 }, { (void *)payload, len } };
  struct sockaddr_storage d = *dst;
  if (d.ss_family == AF_INET6)
    ((struct sockaddr_in6 *)&d)->sin6_port = 0;
  else
    ((struct sockaddr_in *)&d)->sin_port = 0;
  struct msghdr mh;
  memset (&mh, 0, sizeof mh);
  mh.msg_name = &d;
  mh.msg_namelen = dl;
  mh.msg_iov = iov;
  mh.msg_iovlen = 2;
  int fd = dst->ss_family == AF_INET6 && ufd6 >= 0 ? ufd6 : ufd;
  return sendmsg (fd, &mh, 0) >= 0 ? 0 : -1;
}
static void
send_ctrl (const struct sockaddr_storage *dst, socklen_t dl, uint8_t type,
           uint64_t nonce)
{
  uint8_t s[64], body[9];
  body[0] = type;
  for (int i = 0; i < 8; i++)
    body[1 + i] = (uint8_t)(nonce >> (8 * i));
  seal_frame (s, body, 9);
  if ((C.icmp ? icmp_send (dst, dl, s, 12 + 9 + 16) == 0
               : sendto (ufd, s, 12 + 9 + 16, 0,
                         (const struct sockaddr *)dst, dl) > 0))
    atomic_store (&ka_deadline, time (NULL) + C.keepalive);
}

struct txctx
{
  uint8_t *slots;
  size_t slot;
  int n;
  size_t lens[BATCH];
};
static void
tx_encrypt_batch (struct txctx *t)
{
  int i = 0;
  while (i < t->n)
    {
      if (i + 4 <= t->n && t->lens[i] == t->lens[i + 1]
          && t->lens[i] == t->lens[i + 2] && t->lens[i] == t->lens[i + 3])
        {
          uint8_t *ct[4], *mc[4];
          const uint8_t *pt[4], *ad[4], *nn[4];
          uint8_t nonce[4][32] = { 0 };
          uint8_t mac[4][32];
          size_t pt_len = t->lens[i] - 12 - 16;
          for (int k = 0; k < 4; k++)
            {
              uint8_t *slot = t->slots + (size_t)(i + k) * t->slot;
              memcpy (nonce[k], slot, 12);
              ct[k] = slot + 12;
              pt[k] = slot + 12;
              ad[k] = slot;
              nn[k] = nonce[k];
              mc[k] = mac[k];
            }
          ag256_enc4 (ct, mc, pt, pt_len, ad, 12, nn, C.psk);
          for (int k = 0; k < 4; k++)
            memcpy (t->slots + (size_t)(i + k) * t->slot + 12 + pt_len, mac[k],
                    16);
          i += 4;
        }
      else
        {
          seal_now (t->slots + (size_t)i * t->slot, t->lens[i] - 12 - 16);
          i++;
        }
    }
}
static void
tx_flush (struct txctx *t)
{
  if (!t->n)
    return;
  tx_encrypt_batch (t);
  pthread_mutex_lock (&state_mu);
  int known = ep_known;
  struct sockaddr_storage dst = ep_ss;
  socklen_t dl = ep_len;
  pthread_mutex_unlock (&state_mu);
  if (!known)
    {
      t->n = 0;
      return;
    }
  if (C.icmp)
    {
      static uint8_t hdrs[BATCH][8];
      static struct iovec iov[BATCH][2];
      static struct mmsghdr msgs[BATCH];
      struct sockaddr_storage d = dst;
      if (d.ss_family == AF_INET6)
        ((struct sockaddr_in6 *)&d)->sin6_port = 0;
      else
        ((struct sockaddr_in *)&d)->sin_port = 0;
      for (int k = 0; k < t->n; k++)
        {
          uint8_t *slot = t->slots + (size_t)k * t->slot;
          icmp_hdr (&dst, hdrs[k], slot, t->lens[k]);
          iov[k][0].iov_base = hdrs[k];
          iov[k][0].iov_len = 8;
          iov[k][1].iov_base = slot;
          iov[k][1].iov_len = t->lens[k];
          memset (&msgs[k], 0, sizeof msgs[k]);
          msgs[k].msg_hdr.msg_name = &d;
          msgs[k].msg_hdr.msg_namelen = dl;
          msgs[k].msg_hdr.msg_iov = iov[k];
          msgs[k].msg_hdr.msg_iovlen = 2;
        }
      int fd = dst.ss_family == AF_INET6 && ufd6 >= 0 ? ufd6 : ufd;
      int done = 0;
      while (done < t->n)
        {
          int r = sendmmsg (fd, msgs + done, (unsigned)(t->n - done), MSG_ZEROCOPY);
          if (r < 0)
            {
              if (errno == EINTR)
                continue;
              break;
            }
          done += r;
        }
      char ebuf[512];
      while (recv (fd, ebuf, sizeof ebuf, MSG_ERRQUEUE | MSG_DONTWAIT) > 0)
        {
        }
      atomic_store (&ka_deadline,
                    (long)atomic_load_explicit (&tx_now_sec,
                                                memory_order_relaxed)
                        + C.keepalive);
      t->n = 0;
      return;
    }
  int i = 0;
  while (i < t->n)
    {
      int j = i + 1;
      while (j < t->n && t->lens[j] == t->lens[i]
             && t->lens[i] * (size_t)(j - i + 1) <= 65507)
        j++;
      if (j - i >= 2 && t->lens[i] * (size_t)(j - i) <= 65507)
        {
          struct iovec iov[BATCH];
          for (int k = i; k < j; k++)
            {
              iov[k - i].iov_base = t->slots + (size_t)k * t->slot;
              iov[k - i].iov_len = t->lens[k];
            }
          char cbuf[CMSG_SPACE (sizeof (uint16_t))];
          struct msghdr mh;
          memset (&mh, 0, sizeof mh);
          mh.msg_name = &dst;
          mh.msg_namelen = dl;
          mh.msg_iov = iov;
          mh.msg_iovlen = j - i;
          mh.msg_control = cbuf;
          mh.msg_controllen = sizeof cbuf;
          struct cmsghdr *cm = CMSG_FIRSTHDR (&mh);
          cm->cmsg_level = SOL_UDP;
          cm->cmsg_type = UDP_SEGMENT;
          cm->cmsg_len = CMSG_LEN (sizeof (uint16_t));
          *(uint16_t *)CMSG_DATA (cm) = (uint16_t)t->lens[i];
          if (sendmsg (ufd, &mh, 0) >= 0)
            {
              i = j;
              continue;
            }
        }
      struct iovec iov[BATCH];
      struct mmsghdr msgs[BATCH];
      memset (msgs, 0, sizeof msgs);
      for (int k = i; k < j; k++)
        {
          iov[k - i].iov_base = t->slots + (size_t)k * t->slot;
          iov[k - i].iov_len = t->lens[k];
          msgs[k - i].msg_hdr.msg_iov = &iov[k - i];
          msgs[k - i].msg_hdr.msg_iovlen = 1;
          msgs[k - i].msg_hdr.msg_name = &dst;
          msgs[k - i].msg_hdr.msg_namelen = dl;
        }
      int done = 0;
      while (done < j - i)
        {
          int r = sendmmsg (ufd, msgs + done, (unsigned)(j - i - done), 0);
          if (r < 0)
            {
              if (errno == EINTR)
                continue;
              break;
            }
          done += r;
        }
      i = j;
    }
  atomic_store (&ka_deadline,
                (long)atomic_load_explicit (&tx_now_sec, memory_order_relaxed)
                    + C.keepalive);
  t->n = 0;
}
static void
tx_packet (struct txctx *t, uint16_t cs, uint16_t co, const uint8_t *hdr,
           size_t hdr_len, const uint8_t *payload, size_t payload_len)
{
  size_t len = hdr_len + payload_len;
  if (len > tun_mtu)
    return;
  if (t->n == BATCH)
    tx_flush (t);
  uint8_t *slot = t->slots + (size_t)t->n * t->slot;
  seal_into (slot, 0, cs != 0xffff, hdr, hdr_len, payload, payload_len);
  t->lens[t->n++] = 12 + len + 16;
  (void)co;
}
static void
tx_split (struct txctx *t, uint8_t *in, size_t n)
{
  if (!vnet_ok)
    {
      tx_packet (t, 0xffff, 0, in, n, NULL, 0);
      return;
    }
  if (n < TUN_VNET_HDR_LEN)
    return;
  struct virtio_net_hdr vh;
  memcpy (&vh, in, sizeof vh);
  uint8_t *pkt = in + TUN_VNET_HDR_LEN;
  size_t pkt_len = n - TUN_VNET_HDR_LEN;
  if (vh.gso_type == VIRTIO_NET_HDR_GSO_NONE)
    {
      if (vh.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM)
        tx_packet (t, vh.csum_start, vh.csum_offset, pkt, pkt_len, NULL, 0);
      else
        tx_packet (t, 0xffff, 0, pkt, pkt_len, NULL, 0);
      return;
    }
  if (pkt_len < 20 || !vh.gso_size)
    return;
  int v6 = (pkt[0] >> 4) == 6;
  size_t ip_len = vh.csum_start;
  if (ip_len < (v6 ? 40U : 20U) || ip_len + 8 > pkt_len)
    return;
  uint8_t proto = pkt[v6 ? 6 : 9];
  int tcp = proto == IPPROTO_TCP;
  size_t thl = tcp ? (size_t)(pkt[ip_len + 12] >> 4) * 4U : 8U;
  size_t hdr_len = ip_len + thl;
  if (thl < (tcp ? 20U : 8U) || hdr_len >= pkt_len || hdr_len > 128)
    return;
  uint8_t hdr[128];
  size_t data_at = hdr_len;
  unsigned emitted = 0;
  while (data_at < pkt_len)
    {
      size_t data_len = pkt_len - data_at;
      if (data_len > vh.gso_size)
        data_len = vh.gso_size;
      size_t total = hdr_len + data_len;
      memcpy (hdr, pkt, hdr_len);
      if (v6)
        {
          uint16_t pl = (uint16_t)(total - ip_len);
          hdr[4] = (uint8_t)(pl >> 8);
          hdr[5] = (uint8_t)pl;
        }
      else
        {
          uint16_t id = (uint16_t)(((uint16_t)hdr[4] << 8) | hdr[5]);
          hdr[2] = (uint8_t)(total >> 8);
          hdr[3] = (uint8_t)total;
          id = (uint16_t)(id + emitted);
          hdr[4] = (uint8_t)(id >> 8);
          hdr[5] = (uint8_t)id;
          hdr[10] = hdr[11] = 0;
          uint16_t ipc = (uint16_t)~csum (hdr, ip_len, 0);
          hdr[10] = (uint8_t)(ipc >> 8);
          hdr[11] = (uint8_t)ipc;
        }
      if (tcp)
        {
          uint32_t seq
              = get32 (pkt + ip_len + 4) + (uint32_t)(emitted * vh.gso_size);
          hdr[ip_len + 4] = (uint8_t)(seq >> 24);
          hdr[ip_len + 5] = (uint8_t)(seq >> 16);
          hdr[ip_len + 6] = (uint8_t)(seq >> 8);
          hdr[ip_len + 7] = (uint8_t)seq;
          if (data_at + data_len != pkt_len)
            hdr[ip_len + 13] &= (uint8_t)~(0x01U | 0x08U);
        }
      else
        {
          uint16_t ul = (uint16_t)(thl + data_len);
          hdr[ip_len + 4] = (uint8_t)(ul >> 8);
          hdr[ip_len + 5] = (uint8_t)ul;
        }
      tx_packet (t, (uint16_t)ip_len, tcp ? 16 : 6, hdr, hdr_len,
                 pkt + data_at, data_len);
      data_at += data_len;
      emitted++;
    }
}
static void *
tx_thread (void *unused)
{
  (void)unused;
  struct txctx t;
  t.slot = frame_max + 64;
  t.slots = malloc (BATCH * t.slot);
  t.n = 0;
  uint8_t *in = malloc (65536 + 16);
  if (!t.slots || !in)
    die ("malloc failed");
  for (;;)
    {
      atomic_store_explicit (&tx_now_sec, (uint64_t)time (NULL),
                             memory_order_relaxed);
      int tmo = -1;
      if (C.keepalive > 0)
        {
          long due = atomic_load (&ka_deadline) - time (NULL);
          tmo = due > 0 ? (int)(due * 1000) : 0;
        }
      struct pollfd pfd = { .fd = tfd, .events = POLLIN };
      int r = poll (&pfd, 1, tmo);
      if (r < 0)
        {
          if (errno == EINTR)
            continue;
          die ("poll failed");
        }
      if (r > 0 && (pfd.revents & POLLIN))
        {
          for (;;)
            {
              ssize_t n = read (tfd, in, 65536 + 16);
              if (n < 0)
                {
                  if (errno == EAGAIN || errno == EWOULDBLOCK
                      || errno == EINTR)
                    break;
                  dief ("tun read", strerror (errno));
                }
              if (n == 0)
                die ("tun read returned 0");
              tx_split (&t, in, (size_t)n);
              if (t.n >= BATCH - 8)
                break;
            }
          tx_flush (&t);
        }
      if (C.keepalive > 0 && time (NULL) >= atomic_load (&ka_deadline))
        {
          uint8_t *s = t.slots;
          seal_into (s, 0, 0, NULL, 0, NULL, 0);
          t.lens[0] = 12 + 16;
          t.n = 1;
          tx_flush (&t);
          atomic_store (&ka_deadline, time (NULL) + C.keepalive);
        }
    }
  return NULL;
}

struct rxctx
{
  uint8_t *gro;
  size_t gro_len;
  uint16_t gso_size, merged;
  uint16_t cs, co;
  const uint8_t *pend;
  size_t pend_len;
  uint16_t pend_cs, pend_co;
};
#define WQ_N 512
static struct
{
  uint8_t *pkt;
  size_t len;
  uint16_t cs, co, gso;
} wq[WQ_N];
static int wq_head, wq_tail;
static int
tun_try_write (const uint8_t *pkt, size_t len, uint16_t cs, uint16_t co,
               uint16_t gso)
{
  if (gso || !(vnet_ok && cs != 0xffff))
    return tun_write_gso (tfd, vnet_ok, (uint8_t *)pkt, len, gso) < 0
               ? -1
               : 0;
  uint8_t hdr[TUN_VNET_HDR_LEN] = { 0 };
  struct virtio_net_hdr *v = (void *)hdr;
  v->flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
  v->csum_start = cs;
  v->csum_offset = co;
  struct iovec iov[2] = {
    { .iov_base = hdr, .iov_len = sizeof hdr },
    { .iov_base = (void *)pkt, .iov_len = len },
  };
  ssize_t w;
  do
    w = writev (tfd, iov, 2);
  while (w < 0 && errno == EINTR);
  return w < 0 ? -1 : 0;
}
static void
wq_drain (void)
{
  while (wq_head != wq_tail)
    {
      int i = wq_head;
      if (tun_try_write (wq[i].pkt, wq[i].len, wq[i].cs, wq[i].co,
                         wq[i].gso)
          < 0)
        {
          if (errno != EAGAIN && errno != EWOULDBLOCK)
            {
              free (wq[i].pkt);
              wq_head = (wq_head + 1) % WQ_N;
              continue;
            }
          return;
        }
      free (wq[i].pkt);
      wq_head = (wq_head + 1) % WQ_N;
    }
}
static void
gro_write (struct rxctx *x, const uint8_t *pkt, size_t len, uint16_t cs,
           uint16_t co, uint16_t gso_size)
{
  (void)x;
  wq_drain ();
  if (wq_head == wq_tail)
    {
      if (tun_try_write (pkt, len, cs, co, gso_size) == 0)
        return;
      if (errno != EAGAIN && errno != EWOULDBLOCK)
        return;
    }
  int next = (wq_tail + 1) % WQ_N;
  if (next == wq_head)
    return;
  uint8_t *copy = malloc (len);
  if (!copy)
    return;
  memcpy (copy, pkt, len);
  wq[wq_tail].pkt = copy;
  wq[wq_tail].len = len;
  wq[wq_tail].cs = cs;
  wq[wq_tail].co = co;
  wq[wq_tail].gso = gso_size;
  wq_tail = next;
}
static void
gro_flush (struct rxctx *x)
{
  if (x->gro_len)
    {
      gro_write (x, x->gro, x->gro_len, x->cs, x->co,
                 x->merged ? x->gso_size : 0);
      x->gro_len = 0;
      x->gso_size = 0;
      x->merged = 0;
      x->cs = 0xffff;
    }
  else if (x->pend)
    {
      gro_write (x, x->pend, x->pend_len, x->pend_cs, x->pend_co, 0);
      x->pend = NULL;
    }
}
static void
gro_deliver (struct rxctx *x, const uint8_t *pkt, size_t len, uint16_t cs,
             uint16_t co)
{
  if (!x->gro_len && !x->pend)
    {
      x->pend = pkt;
      x->pend_len = len;
      x->pend_cs = cs;
      x->pend_co = co;
      return;
    }
  if (x->pend)
    {
      memcpy (x->gro, x->pend, x->pend_len);
      x->gro_len = x->pend_len;
      x->cs = x->pend_cs;
      x->co = x->pend_co;
      x->pend = NULL;
    }
  uint8_t proto = len >= 20 ? pkt[(pkt[0] >> 4) == 6 ? 6 : 9] : 0;
  int ok = 0;
  if (proto == IPPROTO_TCP)
    ok = tun_gro_tcp (x->gro, &x->gro_len, &x->gso_size, &x->merged, pkt, len);
  else if (proto == IPPROTO_UDP)
    ok = tun_gro_udp (x->gro, &x->gro_len, &x->gso_size, &x->merged, pkt, len);
  if (ok)
    return;
  gro_flush (x);
  x->pend = pkt;
  x->pend_len = len;
  x->pend_cs = cs;
  x->pend_co = co;
}
static void
rx_frame (struct rxctx *x, uint8_t *s, size_t fl,
          const struct sockaddr_storage *name, socklen_t nl, int pre_dec)
{
  if (fl < OVH || fl > frame_max)
    return;
  size_t ptl = fl - 12 - 16;
  uint32_t idx = 0;
  for (int k = 0; k < 4; k++)
    idx |= (uint32_t)s[k] << (8 * k);
  int ctrl = (idx & 0x80000000u) != 0;
  int partial_csum = (idx & 0x40000000u) != 0;
  idx &= 0x3fffffffu;
  if (idx == my_index)
    return;
  uint64_t num = 0;
  for (int k = 0; k < 8; k++)
    num |= (uint64_t)s[4 + k] << (8 * k);
  uint64_t sec = num >> 32;
  uint32_t seq = (uint32_t)num;
  int adopted = idx_known && idx == peer_index;
  if (adopted && win_check (sec, seq))
    return;
  if (!pre_dec)
    {
      uint8_t nonce[32] = { 0 };
      memcpy (nonce, s, 12);
      uint8_t mac[32] = { 0 };
      memcpy (mac, s + 12 + ptl, 16);
      if (ag256_dec (s + 12, s + 12, ptl, mac, s, 12, nonce, C.psk))
        return;
    }
  if (ctrl)
    {
      if (ptl < 9)
        return;
      if (adopted)
        win_commit (sec, seq);
      uint64_t cnonce = 0;
      for (int k = 0; k < 8; k++)
        cnonce |= (uint64_t)s[13 + k] << (8 * k);
      if (s[12] == 1)
        {
          send_ctrl (name, nl, 2, cnonce);
        }
      else if (s[12] == 2)
        {
          pthread_mutex_lock (&state_mu);
          int match = cand_known && cnonce == cand_nonce && idx == cand_index
                      && nl == cand_len
                      && !memcmp (name, &cand_ss, (size_t)nl);
          if (match)
            {
              memcpy (&ep_ss, &cand_ss, (size_t)cand_len);
              ep_len = cand_len;
              ep_known = 1;
              if (!adopted)
                {
                  peer_index = cand_index;
                  idx_known = 1;
                  win_reset ();
                  win_commit (sec, seq);
                }
              ep_num = num;
              cand_known = 0;
            }
          pthread_mutex_unlock (&state_mu);
          if (match)
            fprintf (stderr, "utun: peer endpoint validated\n");
        }
      return;
    }
  if (!adopted)
    {
      pthread_mutex_lock (&state_mu);
      if (!idx_known)
        {
          peer_index = idx;
          idx_known = 1;
          win_commit (sec, seq);
          if (!ep_known)
            {
              memcpy (&ep_ss, name, (size_t)nl);
              ep_len = nl;
              ep_known = 1;
            }
          if (num > ep_num)
            ep_num = num;
          pthread_mutex_unlock (&state_mu);
        }
      else
        {
          int fresh = !cand_known || nl != cand_len
                      || memcmp (name, &cand_ss, (size_t)nl)
                      || idx != cand_index;
          if (fresh)
            {
              memcpy (&cand_ss, name, (size_t)nl);
              cand_len = nl;
              cand_index = idx;
              cand_nonce = rand64 ();
              cand_known = 1;
              cand_deadline = time (NULL) + CAND_TTL;
            }
          struct sockaddr_storage dst = cand_ss;
          socklen_t dl = cand_len;
          uint64_t cn = cand_nonce;
          pthread_mutex_unlock (&state_mu);
          if (fresh)
            send_ctrl (&dst, dl, 1, cn);
          return;
        }
    }
  else
    {
      win_commit (sec, seq);
      if (num > ep_num)
        {
          ep_num = num;
          if (!ep_known || nl != ep_len || memcmp (name, &ep_ss, (size_t)nl))
            {
              pthread_mutex_lock (&state_mu);
              memcpy (&ep_ss, name, (size_t)nl);
              ep_len = nl;
              ep_known = 1;
              pthread_mutex_unlock (&state_mu);
            }
        }
    }
  if (ptl > tun_mtu)
    return;
  if (ptl)
    {
      uint8_t *pkt = s + 12;
      uint16_t cs = 0xffff, co = 0;
      int v6 = (pkt[0] >> 4) == 6;
      size_t ip_len = v6 ? 40U : (size_t)(pkt[0] & 15U) * 4U;
      uint8_t proto = ptl > (v6 ? 6U : 9U) ? pkt[v6 ? 6 : 9] : 0;
      if (partial_csum && (proto == IPPROTO_TCP || proto == IPPROTO_UDP)
          && ip_len >= (v6 ? 40U : 20U)
          && ip_len + (proto == IPPROTO_TCP ? 18U : 8U) <= ptl)
        {
          cs = (uint16_t)ip_len;
          co = proto == IPPROTO_TCP ? 16 : 6;
        }
      gro_deliver (x, pkt, ptl, cs, co);
    }
}
static void *
rx_thread (void *unused)
{
  (void)unused;
  struct rxctx x;
  memset (&x, 0, sizeof x);
  x.gro = malloc (65536 + 16);
  x.cs = 0xffff;
  size_t slot = 65536;
  uint8_t *buf = malloc (RXBATCH * slot);
  if (!x.gro || !buf)
    die ("malloc failed");
  static struct iovec iov[RXBATCH];
  static struct mmsghdr msgs[RXBATCH];
  static struct sockaddr_storage names[RXBATCH];
  static char cbufs[RXBATCH][CMSG_SPACE (sizeof (int))];
  for (int i = 0; i < RXBATCH; i++)
    {
      iov[i].iov_base = buf + (size_t)i * slot;
      iov[i].iov_len = slot;
      msgs[i].msg_hdr.msg_iov = &iov[i];
      msgs[i].msg_hdr.msg_iovlen = 1;
      msgs[i].msg_hdr.msg_name = &names[i];
      msgs[i].msg_hdr.msg_control = cbufs[i];
    }
  for (;;)
    {
      for (int i = 0; i < RXBATCH; i++)
        {
          msgs[i].msg_hdr.msg_namelen = sizeof names[i];
          msgs[i].msg_hdr.msg_controllen = sizeof cbufs[i];
        }
      if (wq_head != wq_tail)
        {
          struct pollfd pfds[2] = {
            { .fd = ufd, .events = POLLIN },
            { .fd = tfd, .events = POLLOUT },
          };
          if (poll (pfds, 2, -1) > 0 && (pfds[1].revents & POLLOUT))
            wq_drain ();
          if (!(pfds[0].revents & POLLIN))
            continue;
        }
      int rfd = ufd;
      if (ufd6 >= 0)
        {
          struct pollfd pfds[2] = {
            { .fd = ufd, .events = POLLIN },
            { .fd = ufd6, .events = POLLIN },
          };
          if (poll (pfds, 2, -1) <= 0)
            continue;
          rfd = (pfds[1].revents & POLLIN) ? ufd6 : ufd;
        }
      int n = recvmmsg (rfd, msgs, RXBATCH, MSG_WAITFORONE, NULL);
      if (n < 0)
        {
          if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            continue;
          dief ("udp recvmmsg", strerror (errno));
        }
      static struct
      {
        uint8_t *s;
        size_t fl;
        int ni;
        int pre;
      } fr[RXBATCH * 48];
      int nf = 0;
      for (int i = 0; i < n; i++)
        {
          size_t fl = msgs[i].msg_len;
          uint8_t *s = buf + (size_t)i * slot;
          if (C.icmp)
            {
              int v6 = names[i].ss_family == AF_INET6;
              size_t off = v6 ? 0 : (size_t)(s[0] & 15U) * 4U;
              int client = (C.seen & S_PEER) != 0;
              uint8_t want = (uint8_t)(v6 ? (client ? 129 : 128)
                                          : (client ? 0 : 8));
              if (fl < off + 8 || s[off] != want)
                continue;
              uint16_t id = (uint16_t)(s[off + 4] << 8 | s[off + 5]);
              if (v6)
                ((struct sockaddr_in6 *)&names[i])->sin6_port = htons (id);
              else
                ((struct sockaddr_in *)&names[i])->sin_port = htons (id);
              s += off + 8;
              fl -= off + 8;
              if (nf < RXBATCH * 48)
                {
                  fr[nf].s = s;
                  fr[nf].fl = fl;
                  fr[nf].ni = i;
                  fr[nf].pre = 0;
                  nf++;
                }
              continue;
            }
          int seg = 0;
          for (struct cmsghdr *cm = CMSG_FIRSTHDR (&msgs[i].msg_hdr); cm;
               cm = CMSG_NXTHDR (&msgs[i].msg_hdr, cm))
            if (cm->cmsg_level == SOL_UDP && cm->cmsg_type == UDP_GRO)
              seg = *(int *)CMSG_DATA (cm);
          if (seg > 0 && fl > (size_t)seg)
            {
              for (size_t off = 0; off < fl && nf < RXBATCH * 48;
                   off += (size_t)seg)
                {
                  size_t one = fl - off > (size_t)seg ? (size_t)seg : fl - off;
                  fr[nf].s = s + off;
                  fr[nf].fl = one;
                  fr[nf].ni = i;
                  fr[nf].pre = 0;
                  nf++;
                }
            }
          else if (nf < RXBATCH * 48)
            {
              fr[nf].s = s;
              fr[nf].fl = fl;
              fr[nf].ni = i;
              fr[nf].pre = 0;
              nf++;
            }
        }
      for (int i = 0; i + 4 <= nf;)
        {
          if (fr[i].fl > OVH && fr[i].fl == fr[i + 1].fl
              && fr[i].fl == fr[i + 2].fl && fr[i].fl == fr[i + 3].fl)
            {
              uint8_t *pt[4], *calc[4];
              const uint8_t *ct[4], *ad[4], *nn[4];
              uint8_t nonce[4][32] = { 0 };
              uint8_t macbuf[4][32];
              size_t ptl = fr[i].fl - 12 - 16;
              for (int k = 0; k < 4; k++)
                {
                  uint8_t *s = fr[i + k].s;
                  memcpy (nonce[k], s, 12);
                  pt[k] = s + 12;
                  ct[k] = s + 12;
                  ad[k] = s;
                  nn[k] = nonce[k];
                  calc[k] = macbuf[k];
                }
              ag256_dec4 (pt, ct, ptl, ad, 12, nn, C.psk, calc);
              for (int k = 0; k < 4; k++)
                {
                  uint8_t d = 0;
                  for (int j = 0; j < 16; j++)
                    d |= macbuf[k][j] ^ fr[i + k].s[12 + ptl + j];
                  fr[i + k].pre = d ? -1 : 1;
                }
              i += 4;
            }
          else
            i++;
        }
      for (int i = 0; i < nf; i++)
        {
          if (fr[i].pre < 0)
            continue;
          rx_frame (&x, fr[i].s, fr[i].fl, &names[fr[i].ni],
                    msgs[fr[i].ni].msg_hdr.msg_namelen, fr[i].pre);
        }
      gro_flush (&x);
      if (cand_known)
        {
          pthread_mutex_lock (&state_mu);
          if (cand_known && time (NULL) >= cand_deadline)
            cand_known = 0;
          pthread_mutex_unlock (&state_mu);
        }
    }
  return NULL;
}

int
main (int argc, char **argv)
{
  setvbuf (stderr, NULL, _IONBF, 0);
  if (argc != 2)
    {
      fprintf (stderr, "usage: utun <config>\n");
      return 1;
    }
  if (geteuid ())
    die ("need root");
  load_cfg (argv[1]);
  int has_peer = (C.seen & S_PEER) != 0;
  if (C.underlay - 48 <= OVH)
    dief ("UnderlayMTU", "too small");
  frame_max = (size_t)(C.underlay - 48);
  tun_mtu = frame_max - OVH;
  my_index = (uint32_t)rand64 () & 0x3fffffffu;
  tx_base_sec = (uint64_t)time (NULL);
  atomic_store (&tx_now_sec, tx_base_sec);
  if (has_peer)
    {
      memcpy (&ep_ss, &C.peer_ss, C.peer_slen);
      ep_len = C.peer_slen;
      ep_known = 1;
    }
  tfd = open_tun ((int)tun_mtu);
  int fam = has_peer ? C.peer_fam : (C.icmp ? AF_INET : AF_INET6);
  int bufsz = 8 * 1024 * 1024;
  ufd = C.icmp ? socket (fam, SOCK_RAW,
                         fam == AF_INET6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP)
               : socket (fam, SOCK_DGRAM, 0);
  if (ufd < 0)
    die ("socket failed");
  if (!has_peer && C.icmp)
    {
      ufd6 = socket (AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
      if (ufd6 < 0)
        die ("socket failed");
      int off6 = 2;
      setsockopt (ufd6, IPPROTO_IPV6, IPV6_CHECKSUM, &off6, sizeof off6);
      setsockopt (ufd6, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
      setsockopt (ufd6, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
    }
  if (!has_peer && !C.icmp)
    {
      int zero = 0;
      if (setsockopt (ufd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero) < 0)
        die ("set v6only failed");
    }
  int one = 1;
  if (!C.icmp)
    setsockopt (ufd, IPPROTO_UDP, UDP_GRO, &one, sizeof one);
  else
    {
      int off = 2;
      if (fam == AF_INET6)
        setsockopt (ufd, IPPROTO_IPV6, IPV6_CHECKSUM, &off, sizeof off);
      else
        setsockopt (ufd, IPPROTO_IP, IP_CHECKSUM, &off, sizeof off);
      setsockopt (ufd, SOL_SOCKET, SO_ZEROCOPY, &one, sizeof one);
    }
  setsockopt (ufd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
  setsockopt (ufd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
  if (C.icmp)
    {
    }
  else if (fam == AF_INET6)
    {
      struct sockaddr_in6 s;
      memset (&s, 0, sizeof s);
      s.sin6_family = AF_INET6;
      s.sin6_port = htons ((uint16_t)C.port);
      if (bind (ufd, (struct sockaddr *)&s, sizeof s) < 0)
        die ("bind failed");
    }
  else
    {
      struct sockaddr_in s;
      memset (&s, 0, sizeof s);
      s.sin_family = AF_INET;
      s.sin_port = htons ((uint16_t)C.port);
      if (bind (ufd, (struct sockaddr *)&s, sizeof s) < 0)
        die ("bind failed");
    }
  if (fcntl (tfd, F_SETFL, O_NONBLOCK) < 0)
    die ("fcntl tun failed");
  fprintf (stderr, "utun: %s up, tun mtu %zu, vnet %d\n", C.tun, tun_mtu,
           vnet_ok);
  ag256_init ();
  atomic_store (&ka_deadline, time (NULL));
  sigset_t mask;
  sigemptyset (&mask);
  sigaddset (&mask, SIGINT);
  sigaddset (&mask, SIGTERM);
  if (sigprocmask (SIG_BLOCK, &mask, NULL) < 0)
    die ("sigprocmask failed");
  pthread_t tx, rx;
  if (pthread_create (&tx, NULL, tx_thread, NULL)
      || pthread_create (&rx, NULL, rx_thread, NULL))
    die ("pthread_create failed");
  int sig;
  sigwait (&mask, &sig);
  return 0;
}
