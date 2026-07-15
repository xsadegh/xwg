typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(NAME) __attribute__((section(NAME), used))
#define __always_inline inline __attribute__((always_inline))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_RINGBUF 27

#define BPF_ANY 0
#define BPF_NOEXIST 1

#define XDP_ABORTED 0
#define XDP_DROP 1
#define XDP_PASS 2

#define TC_ACT_OK 0
#define TC_ACT_SHOT 2

#define ETH_P_IP 0x0800
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88A8
#define ETH_P_QINQ1 0x9100

#define IPPROTO_UDP 17

struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};

struct __sk_buff {
	__u32 len;
	__u32 pkt_type;
	__u32 mark;
	__u32 queue_mapping;
	__u32 protocol;
	__u32 vlan_present;
	__u32 vlan_tci;
	__u32 vlan_proto;
	__u32 priority;
	__u32 ingress_ifindex;
	__u32 ifindex;
	__u32 tc_index;
	__u32 cb[5];
	__u32 hash;
	__u32 tc_classid;
	__u32 data;
	__u32 data_end;
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static long (*bpf_ringbuf_output)(void *ringbuf, const void *data, __u64 size, __u64 flags) = (void *)130;

static __always_inline __u16 bpf_bswap16(__u16 x)
{
	return __builtin_bswap16(x);
}

static __always_inline __u16 bpf_htons(__u16 x)
{
	return bpf_bswap16(x);
}

static __always_inline __u16 bpf_ntohs(__u16 x)
{
	return bpf_bswap16(x);
}

#define NS_PER_SEC 1000000000ULL
#define MAX_ACCUM_NS (10ULL * NS_PER_SEC)
#define RECONNECT_TIMEOUT_NS (60ULL * NS_PER_SEC)

#define ECN_MASK 0x03
#define ECN_ECT_0 0x02
#define ECN_ECT_1 0x01
#define ECN_CE 0x03

struct ethhdr {
	__u8 h_dest[6];
	__u8 h_source[6];
	__u16 h_proto;
};

struct vlan_hdr {
	__u16 h_vlan_tci;
	__u16 h_vlan_encapsulated_proto;
};

struct iphdr {
	__u8 version_ihl;
	__u8 tos;
	__u16 tot_len;
	__u16 id;
	__u16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__u16 check;
	__u32 saddr;
	__u32 daddr;
};

struct udphdr {
	__u16 source;
	__u16 dest;
	__u16 len;
	__u16 check;
};

struct config {
	__u16 listen_port;
	__u16 pad0;
	__u32 pad1;
	__u64 rate_bytes_per_sec;
	__u64 burst_bytes;
};

struct peer_key {
	__u32 src_ip;
	__u16 src_port;
	__u16 dst_port;
};

struct peer_bucket {
	__u64 tokens;
	__u64 last_ns;
	__u8 ecn_state;
	__u8 _pad[7];
};

struct connection_event {
	__u32 src_ip;
	__u32 payload_len;
	__u16 src_port;
	__u16 dst_port;
};

struct packet_view {
	__u32 src_ip;
	__u16 src_port;
	__u16 dst_port;
	__u32 payload_len;
	void *payload;
	__u8 ecn_outer;
	__u8 _pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct peer_key);
	__type(value, struct peer_bucket);
} peer_buckets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} connection_events SEC(".maps");

static __always_inline struct config *load_config(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&config_map, &key);
}

static __always_inline __u8 ecn_from_tos(__u8 tos)
{
	return tos & ECN_MASK;
}

static __always_inline __u8 ecn_merge(__u8 outer_ecn, __u8 inner_ecn)
{
	if ((inner_ecn & ECN_ECT_0) == 0 && (inner_ecn & ECN_ECT_1) == 0)
		return outer_ecn;

	if ((inner_ecn & ECN_CE) == ECN_CE)
		return ECN_CE;

	if ((outer_ecn & ECN_CE) == ECN_CE)
		return ECN_CE;

	return outer_ecn;
}

static __always_inline void emit_connection_event(struct packet_view *view)
{
	struct connection_event event = {
		.src_ip = view->src_ip,
		.payload_len = view->payload_len,
		.src_port = view->src_port,
		.dst_port = view->dst_port,
	};

	bpf_ringbuf_output(&connection_events, &event, sizeof(event), 0);
}

static __always_inline int parse_ipv4_udp(void *data, void *data_end, struct packet_view *view)
{
	struct ethhdr *eth = data;
	void *cursor;
	__u16 h_proto;

	view->src_ip = 0;
	view->src_port = 0;
	view->dst_port = 0;
	view->payload_len = 0;
	view->payload = 0;
	view->ecn_outer = 0;

	if ((void *)(eth + 1) > data_end)
		return 0;

	h_proto = eth->h_proto;
	cursor = (void *)(eth + 1);

#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (h_proto == bpf_htons(ETH_P_8021Q) ||
		    h_proto == bpf_htons(ETH_P_8021AD) ||
		    h_proto == bpf_htons(ETH_P_QINQ1)) {
			struct vlan_hdr *vh = cursor;

			if ((void *)(vh + 1) > data_end)
				return 0;

			h_proto = vh->h_vlan_encapsulated_proto;
			cursor = (void *)(vh + 1);
		}
	}

	if (h_proto != bpf_htons(ETH_P_IP))
		return 0;

	struct iphdr *iph = cursor;
	if ((void *)(iph + 1) > data_end)
		return 0;

	if ((iph->version_ihl >> 4) != 4)
		return 0;

	__u32 ihl = (iph->version_ihl & 0x0f) * 4;
	if (ihl < sizeof(*iph))
		return -1;
	if ((void *)iph + ihl > data_end)
		return -1;

	view->ecn_outer = ecn_from_tos(iph->tos);

	if (iph->protocol != IPPROTO_UDP)
		return 0;

	__u16 frag = bpf_ntohs(iph->frag_off);
	if (frag & 0x1fff)
		return 0;

	struct udphdr *udp = (void *)iph + ihl;
	if ((void *)(udp + 1) > data_end)
		return -1;

	view->src_ip = iph->saddr;
	view->src_port = udp->source;
	view->dst_port = udp->dest;

	__u16 udp_len = bpf_ntohs(udp->len);
	if (udp_len < sizeof(*udp))
		return -1;

	void *payload = (void *)(udp + 1);
	__u32 payload_len = udp_len - sizeof(*udp);
	if ((void *)payload + payload_len > data_end)
		return -1;

	view->payload = payload;
	view->payload_len = payload_len;
	return 1;
}

static __always_inline int wireguard_payload_ok(struct packet_view *view, void *data_end)
{
	if (view->payload_len < 4)
		return 0;

	__u8 *p = view->payload;
	if ((void *)(p + 4) > data_end)
		return 0;

	if (p[0] < 1 || p[0] > 4)
		return 0;

	switch (p[0]) {
	case 1:
		return view->payload_len >= 140 && view->payload_len <= 160;
	case 2:
		return view->payload_len >= 85 && view->payload_len <= 100;
	case 3:
		return view->payload_len >= 55 && view->payload_len <= 75;
	case 4:
		return view->payload_len >= 32 && view->payload_len <= 2048;
	default:
		return 0;
	}
}

static __always_inline int consume_peer_tokens(struct packet_view *view, __u32 packet_len, struct config *cfg)
{
	struct peer_key key = {
		.src_ip = view->src_ip,
		.src_port = view->src_port,
		.dst_port = view->dst_port,
	};
	struct peer_bucket *bucket;
	__u64 now;
	__u64 burst;
	__u64 tokens;
	__u64 elapsed;

	now = bpf_ktime_get_ns();
	burst = cfg->burst_bytes;
	if (burst < packet_len)
		burst = packet_len;

	bucket = bpf_map_lookup_elem(&peer_buckets, &key);
	if (!bucket) {
		struct peer_bucket initial = {
			.tokens = burst,
			.last_ns = now,
			.ecn_state = view->ecn_outer,
		};

		bpf_map_update_elem(&peer_buckets, &key, &initial, BPF_NOEXIST);
		emit_connection_event(view);

		bucket = bpf_map_lookup_elem(&peer_buckets, &key);
		if (!bucket)
			return 1;
	} else {
		elapsed = now - bucket->last_ns;
		if (elapsed > RECONNECT_TIMEOUT_NS) {
			bucket->tokens = burst;
			bucket->last_ns = now;
			bucket->ecn_state = view->ecn_outer;
			emit_connection_event(view);
		}
	}

	if (view->ecn_outer != 0) {
		bucket->ecn_state = ecn_merge(bucket->ecn_state, view->ecn_outer);
	}

	if (cfg->rate_bytes_per_sec == 0)
		return 1;

	tokens = bucket->tokens;
	if (tokens > burst)
		tokens = burst;

	elapsed = now - bucket->last_ns;
	if (elapsed > MAX_ACCUM_NS) {
		elapsed = MAX_ACCUM_NS;
		bucket->last_ns = now - elapsed;
	}

	if (elapsed > 0 && tokens < burst) {
		__u64 add = (elapsed * cfg->rate_bytes_per_sec) / NS_PER_SEC;

		if (add > 0) {
			tokens += add;
			if (tokens >= burst) {
				tokens = burst;
				bucket->last_ns = now;
			} else {
				__u64 advanced = (add * NS_PER_SEC) / cfg->rate_bytes_per_sec;

				if (advanced > elapsed)
					advanced = elapsed;
				bucket->last_ns += advanced;
			}
		}
	} else if (tokens >= burst) {
		bucket->last_ns = now;
	}

	if (tokens < packet_len) {
		bucket->tokens = tokens;
		return 0;
	}

	tokens -= packet_len;
	bucket->tokens = tokens;
	return 1;
}

SEC("xdp")
int xwg_firewall(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct packet_view view;
	struct config *cfg;
	int parsed;

	cfg = load_config();
	if (!cfg)
		return XDP_PASS;

	parsed = parse_ipv4_udp(data, data_end, &view);
	if (view.dst_port != cfg->listen_port)
		return XDP_PASS;

	if (parsed != 1 || !wireguard_payload_ok(&view, data_end))
		return XDP_DROP;

	return XDP_PASS;
}

SEC("tc")
int xwg_ingress(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct packet_view view;
	struct config *cfg;
	int parsed;
	__u8 msg_type;

	cfg = load_config();
	if (!cfg)
		return TC_ACT_OK;

	parsed = parse_ipv4_udp(data, data_end, &view);
	if (view.dst_port != cfg->listen_port)
		return TC_ACT_OK;

	if (parsed != 1 || !wireguard_payload_ok(&view, data_end))
		return TC_ACT_SHOT;

	if (view.payload_len < 1)
		return TC_ACT_SHOT;

	__u8 *payload = view.payload;
	if ((void *)(payload + 1) > data_end)
		return TC_ACT_SHOT;

	msg_type = payload[0];

	if (msg_type >= 1 && msg_type <= 3) {
		return TC_ACT_OK;
	}

	if (msg_type == 4) {
		if (!consume_peer_tokens(&view, skb->len, cfg))
			return TC_ACT_SHOT;
		return TC_ACT_OK;
	}

	return TC_ACT_SHOT;
}

char _license[] SEC("license") = "GPL";
