// SPDX-License-Identifier: MIT OR GPL-2.0
// Counts the bytes each socket sends and hands to its program. Built by build.rs with clang.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define MSG_PEEK 2

// Only the fields used: CO-RE finds them by name in the running kernel.
struct in6_addr {
	__u8 bytes[16];
};

typedef struct {
	__s64 counter;
} atomic64_t;

struct sock_common {
	atomic64_t skc_cookie;
	__be32 skc_daddr;
	__be32 skc_rcv_saddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
	__u16 sk_protocol;
} __attribute__((preserve_access_index));

struct msghdr {
	void *msg_name;
} __attribute__((preserve_access_index));

struct socket {
	struct sock *sk;
} __attribute__((preserve_access_index));

struct task_struct {
	__u64 start_boottime;
	struct task_struct *group_leader;
	char comm[16];
} __attribute__((preserve_access_index));

// Same layout as FlowKey, FlowValue and Event in src/probe/ebpf.rs.
struct flow_key {
	// The socket cookie: unlike the socket's address, never given to another socket.
	__u64 cookie;
	__u8 peer[16];
	__u16 peer_port;
	__u16 pad[3];
};

struct flow_value {
	__u64 tx;
	__u64 rx;
	__u32 tgid;
	__u16 family;
	__u8 proto;
	__u8 pad;
	__u8 local[16];
	__u8 remote[16];
	__u16 local_port;
	__u16 remote_port;
	__u32 pad2;
	char comm[16];
};

// Not LRU: a full table must show as untracked bytes, never drop counts silently.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct flow_value);
} FLOWS SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} UNTRACKED SEC(".maps");

#define EVENT_CLOSED 1
#define EVENT_TALKER 2

struct event {
	__u32 kind;
	__u32 tgid;
	// The socket cookie (closed) or the process start time in ns since boot (talker).
	__u64 value;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} EVENTS SEC(".maps");

// Processes already announced, with their start time: a reused pid is announced again.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u64);
} KNOWN SEC(".maps");

struct peer {
	__u8 addr[16];
	__u16 family;
	__u16 port;
};

// The peer an unconnected UDP socket is sending to or has just received from, kept per
// thread between the UDP function and the length tracepoint that follows on the same thread.
struct pending {
	__u64 sk;
	struct peer peer;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct pending);
} PENDING SEC(".maps");

static __always_inline void announce(__u32 tgid)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 start = BPF_CORE_READ(task, group_leader, start_boottime);
	__u64 *known = bpf_map_lookup_elem(&KNOWN, &tgid);
	if (known && *known == start)
		return;
	bpf_map_update_elem(&KNOWN, &tgid, &start, BPF_ANY);
	struct event event = { .kind = EVENT_TALKER, .tgid = tgid, .value = start };
	bpf_ringbuf_output(&EVENTS, &event, sizeof(event), 0);
}

static __always_inline void count(struct sock *sk, __u8 proto, struct peer *peer, __u64 tx, __u64 rx)
{
	struct flow_key key = {};
	key.cookie = bpf_get_socket_cookie(sk);
	if (peer) {
		__builtin_memcpy(key.peer, peer->addr, 16);
		key.peer_port = peer->port;
	}
	struct flow_value *value = bpf_map_lookup_elem(&FLOWS, &key);
	if (!value) {
		struct flow_value init = {};
		init.tgid = bpf_get_current_pid_tgid() >> 32;
		init.proto = proto;
		// The process's name, not the name of the thread that happens to send.
		struct task_struct *task = (struct task_struct *)bpf_get_current_task();
		BPF_CORE_READ_STR_INTO(&init.comm, task, group_leader, comm);
		init.family = BPF_CORE_READ(sk, __sk_common.skc_family);
		init.local_port = BPF_CORE_READ(sk, __sk_common.skc_num);
		init.remote_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
		if (init.family == AF_INET) {
			__be32 remote = BPF_CORE_READ(sk, __sk_common.skc_daddr);
			__be32 local = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
			__builtin_memcpy(init.remote, &remote, 4);
			__builtin_memcpy(init.local, &local, 4);
		} else {
			BPF_CORE_READ_INTO(&init.remote, sk, __sk_common.skc_v6_daddr);
			BPF_CORE_READ_INTO(&init.local, sk, __sk_common.skc_v6_rcv_saddr);
		}
		if (peer) {
			__builtin_memcpy(init.remote, peer->addr, 16);
			init.remote_port = peer->port;
			init.family = peer->family;
		}
		announce(init.tgid);
		bpf_map_update_elem(&FLOWS, &key, &init, BPF_NOEXIST);
		value = bpf_map_lookup_elem(&FLOWS, &key);
		if (!value) {
			__u32 zero = 0;
			__u64 *untracked = bpf_map_lookup_elem(&UNTRACKED, &zero);
			if (untracked)
				__sync_fetch_and_add(untracked, tx + rx);
			return;
		}
	}
	if (tx)
		__sync_fetch_and_add(&value->tx, tx);
	if (rx)
		__sync_fetch_and_add(&value->rx, rx);
}

// A sockaddr_in or sockaddr_in6, in the kernel's copy.
static __always_inline int peer_from_name(void *name, struct peer *peer)
{
	__u16 family = 0;
	__be16 port = 0;
	bpf_probe_read_kernel(&family, sizeof(family), name);
	bpf_probe_read_kernel(&port, sizeof(port), name + 2);
	if (family == AF_INET)
		bpf_probe_read_kernel(peer->addr, 4, name + 4);
	else if (family == AF_INET6)
		bpf_probe_read_kernel(peer->addr, 16, name + 8);
	else
		return -1;
	peer->family = family;
	peer->port = bpf_ntohs(port);
	return 0;
}

static __always_inline void remember_peer(struct sock *sk, struct msghdr *msg)
{
	void *name = BPF_CORE_READ(msg, msg_name);
	struct pending pending = {};
	if (!name || peer_from_name(name, &pending.peer) != 0)
		return;
	pending.sk = (__u64)sk;
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	bpf_map_update_elem(&PENDING, &tid, &pending, BPF_ANY);
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(udp_sendmsg_entry, struct sock *sk, struct msghdr *msg)
{
	remember_peer(sk, msg);
	return 0;
}

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(udpv6_sendmsg_entry, struct sock *sk, struct msghdr *msg)
{
	remember_peer(sk, msg);
	return 0;
}

// At the exit, the kernel has written the sender's address into msg_name.
SEC("fexit/udp_recvmsg")
int BPF_PROG(udp_recvmsg_exit, struct sock *sk, struct msghdr *msg)
{
	remember_peer(sk, msg);
	return 0;
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(udpv6_recvmsg_exit, struct sock *sk, struct msghdr *msg)
{
	remember_peer(sk, msg);
	return 0;
}

static __always_inline void counted(struct sock *sk, int ret, int flags, int sent)
{
	if (!sk)
		return;
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return;
	__u8 proto = BPF_CORE_READ(sk, sk_protocol);
	struct peer peer = {};
	int has_peer = 0;
	if (proto == IPPROTO_UDP) {
		__u32 tid = (__u32)bpf_get_current_pid_tgid();
		struct pending *pending = bpf_map_lookup_elem(&PENDING, &tid);
		if (pending && pending->sk == (__u64)sk &&
		    BPF_CORE_READ(sk, __sk_common.skc_dport) == 0) {
			peer = pending->peer;
			has_peer = 1;
		}
		bpf_map_delete_elem(&PENDING, &tid);
	} else if (proto != IPPROTO_TCP) {
		return;
	}
	if (ret <= 0 || (flags & MSG_PEEK))
		return;
	count(sk, proto, has_peer ? &peer : 0, sent ? ret : 0, sent ? 0 : ret);
}

// Every sendmsg and recvmsg of every socket ends here, whatever the kernel inlined.
SEC("tp_btf/sock_send_length")
int BPF_PROG(sock_send_length, struct sock *sk, int ret, int flags)
{
	counted(sk, ret, flags, 1);
	return 0;
}

SEC("tp_btf/sock_recv_length")
int BPF_PROG(sock_recv_length, struct sock *sk, int ret, int flags)
{
	counted(sk, ret, flags, 0);
	return 0;
}

// The program let go of the socket: no more bytes will be counted for it.
static __always_inline void released(struct socket *sock)
{
	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return;
	// Zero when no byte was ever counted: the cookie is given on first use.
	__u64 cookie = BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);
	if (!cookie)
		return;
	struct event event = { .kind = EVENT_CLOSED, .tgid = bpf_get_current_pid_tgid() >> 32, .value = cookie };
	bpf_ringbuf_output(&EVENTS, &event, sizeof(event), 0);
}

SEC("fentry/inet_release")
int BPF_PROG(inet_release_entry, struct socket *sock)
{
	released(sock);
	return 0;
}

SEC("fentry/inet6_release")
int BPF_PROG(inet6_release_entry, struct socket *sock)
{
	released(sock);
	return 0;
}

#define PACKET_OUTGOING 4

struct conn {
	__u8 source[16], destination[16];
	__be16 ports[2];
};

// Openings longer than their first segment: the next segment of the connection is kept too.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct conn);
	__type(value, __u8);
} CONTINUED SEC(".maps");

// Keeps only what can name a server: DNS (port 53) and the opening of a TLS connection.
// On a SOCK_DGRAM packet socket, the data starts at the IP header whatever the link.
SEC("socket")
int names_filter(struct __sk_buff *skb)
{
	__u8 first = 0, proto = 0;
	__u32 l4 = 0;
	if (bpf_skb_load_bytes(skb, 0, &first, 1) < 0)
		return 0;
	if (first >> 4 == 4) {
		l4 = (first & 0x0f) * 4;
		bpf_skb_load_bytes(skb, 9, &proto, 1);
	} else if (first >> 4 == 6) {
		l4 = 40;
		bpf_skb_load_bytes(skb, 6, &proto, 1);
	} else {
		return 0;
	}
	__be16 ports[2] = {};
	if (bpf_skb_load_bytes(skb, l4, ports, sizeof(ports)) < 0)
		return 0;
	__u16 source = bpf_ntohs(ports[0]), destination = bpf_ntohs(ports[1]);
	if ((proto == IPPROTO_UDP || proto == IPPROTO_TCP) && (source == 53 || destination == 53))
		return skb->len;
	if (proto != IPPROTO_TCP || skb->pkt_type != PACKET_OUTGOING)
		return 0;
	struct conn conn = {};
	conn.ports[0] = ports[0];
	conn.ports[1] = ports[1];
	if (first >> 4 == 4) {
		bpf_skb_load_bytes(skb, 12, conn.source, 4);
		bpf_skb_load_bytes(skb, 16, conn.destination, 4);
	} else {
		bpf_skb_load_bytes(skb, 8, conn.source, 16);
		bpf_skb_load_bytes(skb, 24, conn.destination, 16);
	}
	if (bpf_map_delete_elem(&CONTINUED, &conn) == 0)
		return skb->len;
	__u8 offset = 0;
	__u8 hello[6] = {};
	if (bpf_skb_load_bytes(skb, l4 + 12, &offset, 1) < 0)
		return 0;
	__u32 payload = l4 + (offset >> 4) * 4;
	if (bpf_skb_load_bytes(skb, payload, hello, sizeof(hello)) < 0)
		return 0;
	if (hello[0] != 0x16 || hello[1] != 0x03 || hello[5] != 0x01)
		return 0;
	__u32 record = 5 + ((__u32)hello[3] << 8 | hello[4]);
	if (skb->len < payload + record) {
		__u8 yes = 1;
		bpf_map_update_elem(&CONTINUED, &conn, &yes, BPF_ANY);
	}
	return skb->len;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
