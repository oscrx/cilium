/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

/* Traffic from the network to a LoadBalancer VIP with a wildcard service
 * entry that matches no service frontend (GH-14118):
 * - ICMP/ICMPv6 echo requests get an echo reply from the VIP,
 * - other traffic is rejected with ICMP port unreachable,
 * while a matching frontend is still load-balanced and traffic to addresses
 * without a wildcard entry is passed on unchanged.
 *
 * Included by tc_nodeport_lb_vip_unmatched.c (SNAT mode) and
 * tc_nodeport_lb_vip_unmatched_dsr.c (DSR mode, VIP_TEST_DSR defined).
 */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

/* Enable code paths under test */
#define ENABLE_IPV4			1
#define ENABLE_IPV6			1

#define CLIENT_IP	v4_ext_one
#define CLIENT_PORT	tcp_src_one

#define FRONTEND_IP	v4_svc_two
#define FRONTEND_PORT	tcp_svc_two
#define UNKNOWN_PORT	__bpf_htons(444)
#define OTHER_IP	v4_svc_three

#define BACKEND_IP	v4_pod_three
#define BACKEND_PORT	__bpf_htons(8080)

#define ECHO_ID		__bpf_htons(0x1234)
#define ECHO_SEQ	__bpf_htons(7)
#define ICMP_MSG_LEN	(sizeof(struct icmphdr) + sizeof(default_data))

static volatile const __u8 *client_mac = mac_one;
static volatile const __u8 *lb_mac = mac_host;

static const union v6addr client_ip6 = { .addr = v6_ext_node_one_addr };
static const union v6addr frontend_ip6 = { .addr = v6_svc_one_addr };
static const union v6addr other_ip6 = { .addr = v6_svc_two_addr };
static const union v6addr backend_ip6 = { .addr = v6_pod_one_addr };

static volatile const __u8 *backend_mac = mac_two;

#define DEFAULT_IFACE	24

/* Forward to the backend via a fixed interface, so that the "matched port"
 * tests can observe the load-balanced packet.
 */
#define fib_lookup mock_fib_lookup
long mock_fib_lookup(__maybe_unused struct __ctx_buff * volatile ctx,
		     struct bpf_fib_lookup *params, int plen, __u32 flags)
{
	/* Keep plen/flags alive, see tc_nodeport_lb4_nat_lb.c. */
	volatile int plen_sink = plen;
	volatile __u32 flags_sink = flags;

	(void)plen_sink;
	(void)flags_sink;

	if (!params)
		return BPF_FIB_LKUP_RET_BLACKHOLE;

	params->ifindex = DEFAULT_IFACE;
	__bpf_memcpy_builtin(params->smac, (__u8 *)lb_mac, ETH_ALEN);
	__bpf_memcpy_builtin(params->dmac, (__u8 *)backend_mac, ETH_ALEN);
	return 0;
}

#include "lib/bpf_host.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(bool, enable_nodeport, true)
ASSIGN_CONFIG(bool, enable_no_service_endpoints_routable, true)
ASSIGN_CONFIG(bool, enable_lb_vip_echo_reply, true)
ASSIGN_CONFIG(bool, enable_lb_vip_unmatched_reject, true)
#ifdef VIP_TEST_DSR
ASSIGN_CONFIG(struct dsr_config, dsr_cfg, {
	.enable = true,
	.enable_icmp_errors = true,
	.dispatch_mode = DSR_DISPATCH_OPT,
})
#endif

#include "lib/ipcache.h"
#include "lib/lb.h"

/* Folded one's complement sum, 0 for data that includes a valid checksum. */
static __always_inline __sum16 icmp4_csum_check(const struct icmphdr *icmp)
{
	return csum_fold(csum_diff(NULL, 0, (void *)icmp, ICMP_MSG_LEN, 0));
}

static __always_inline __sum16 icmp6_csum_check(const struct ipv6hdr *ip6,
						const struct icmp6hdr *icmp6)
{
	__be32 pseudo[2] = { bpf_htonl(ICMP_MSG_LEN), bpf_htonl(IPPROTO_ICMPV6) };
	__wsum sum;

	sum = csum_diff(NULL, 0, (void *)&ip6->saddr, 2 * sizeof(ip6->saddr), 0);
	sum = csum_diff(NULL, 0, pseudo, sizeof(pseudo), sum);
	sum = csum_diff(NULL, 0, (void *)icmp6, ICMP_MSG_LEN, sum);
	return csum_fold(sum);
}

static __always_inline void setup_services(void)
{
	__u16 revnat_id = 1;

	/* Real frontend with one backend, plus the VIP's wildcard entry. */
	lb_v4_add_service(FRONTEND_IP, FRONTEND_PORT, IPPROTO_TCP, 1, revnat_id);
	lb_v4_add_backend(FRONTEND_IP, FRONTEND_PORT, 1, 124, BACKEND_IP,
			  BACKEND_PORT, IPPROTO_TCP, 0);
	lb_v4_add_service(FRONTEND_IP, LB_SVC_WILDCARD_DPORT,
			  LB_SVC_WILDCARD_PROTO, 0, revnat_id);

	ipcache_v4_add_entry(BACKEND_IP, 0, 112233, 0, 0);
}

static __always_inline void setup_services6(void)
{
	__u16 revnat_id = 2;

	lb_v6_add_service(&frontend_ip6, FRONTEND_PORT, IPPROTO_TCP, 1, revnat_id);
	lb_v6_add_backend(&frontend_ip6, FRONTEND_PORT, 1, 125, &backend_ip6,
			  BACKEND_PORT, IPPROTO_TCP, 0);
	lb_v6_add_service(&frontend_ip6, LB_SVC_WILDCARD_DPORT,
			  LB_SVC_WILDCARD_PROTO, 0, revnat_id);

	ipcache_v6_add_entry(&backend_ip6, 0, 112233, 0, 0);
}

/* ------------------------------------------------------------------------ */
/* IPv4                                                                     */
/* ------------------------------------------------------------------------ */

static __always_inline int build_echo4(struct __ctx_buff *ctx, __be32 daddr)
{
	struct pktgen builder;
	struct icmphdr *icmp;
	void *data, *data_end;

	pktgen__init(&builder, ctx);

	icmp = pktgen__push_ipv4_icmp_packet(&builder, (__u8 *)client_mac,
					     (__u8 *)lb_mac, CLIENT_IP, daddr,
					     ICMP_ECHO);
	if (!icmp)
		return TEST_ERROR;
	icmp->un.echo.id = ECHO_ID;
	icmp->un.echo.sequence = ECHO_SEQ;

	if (!pktgen__push_data(&builder, default_data, sizeof(default_data)))
		return TEST_ERROR;

	pktgen__finish(&builder);

	/* pktgen doesn't compute ICMP checksums. */
	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	icmp = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
	if ((void *)icmp + ICMP_MSG_LEN > data_end)
		return TEST_ERROR;
	icmp->checksum = 0;
	icmp->checksum = csum_fold(csum_diff(NULL, 0, (void *)icmp, ICMP_MSG_LEN, 0));

	return 0;
}

static __always_inline int build_tcp4(struct __ctx_buff *ctx, __be16 dport)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

	if (!pktgen__push_ipv4_tcp_packet(&builder, (__u8 *)client_mac,
					  (__u8 *)lb_mac, CLIENT_IP, FRONTEND_IP,
					  CLIENT_PORT, dport))
		return TEST_ERROR;

	if (!pktgen__push_data(&builder, default_data, sizeof(default_data)))
		return TEST_ERROR;

	pktgen__finish(&builder);
	return 0;
}

/* Echo request to the VIP is answered by the VIP. */
PKTGEN(PROG_TYPE, "tc_nodeport_lb4_vip_echo_reply")
int tc_nodeport_lb4_vip_echo_reply_pktgen(struct __ctx_buff *ctx)
{
	return build_echo4(ctx, FRONTEND_IP);
}

SETUP(PROG_TYPE, "tc_nodeport_lb4_vip_echo_reply")
int tc_nodeport_lb4_vip_echo_reply_setup(struct __ctx_buff *ctx)
{
	setup_services();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb4_vip_echo_reply")
int tc_nodeport_lb4_vip_echo_reply_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct ethhdr *l2;
	struct iphdr *l3;
	struct icmphdr *l4;
	char *payload;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	assert(*status_code == CTX_ACT_REDIRECT);

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(*l2) > data_end)
		test_fatal("l2 out of bounds");
	l3 = (void *)l2 + sizeof(*l2);
	if ((void *)l3 + sizeof(*l3) > data_end)
		test_fatal("l3 out of bounds");
	l4 = (void *)l3 + sizeof(*l3);
	if ((void *)l4 + ICMP_MSG_LEN > data_end)
		test_fatal("l4 out of bounds");
	payload = (void *)l4 + sizeof(*l4);

	assert(memcmp(l2->h_source, (__u8 *)lb_mac, ETH_ALEN) == 0);
	assert(memcmp(l2->h_dest, (__u8 *)client_mac, ETH_ALEN) == 0);

	assert(l3->saddr == FRONTEND_IP);
	assert(l3->daddr == CLIENT_IP);
	assert(l3->protocol == IPPROTO_ICMP);
	assert(l3->ttl == IPDEFTTL);
	assert(csum_fold(csum_diff(NULL, 0, l3, sizeof(*l3), 0)) == 0);

	assert(l4->type == ICMP_ECHOREPLY);
	assert(l4->code == 0);
	assert(l4->un.echo.id == ECHO_ID);
	assert(l4->un.echo.sequence == ECHO_SEQ);
	assert(memcmp(payload, default_data, sizeof(default_data)) == 0);
	assert(icmp4_csum_check(l4) == 0);

	test_finish();
}

/* Echo request to an address without a wildcard entry is left alone. */
PKTGEN(PROG_TYPE, "tc_nodeport_lb4_vip_echo_other_ip")
int tc_nodeport_lb4_vip_echo_other_ip_pktgen(struct __ctx_buff *ctx)
{
	return build_echo4(ctx, OTHER_IP);
}

SETUP(PROG_TYPE, "tc_nodeport_lb4_vip_echo_other_ip")
int tc_nodeport_lb4_vip_echo_other_ip_setup(struct __ctx_buff *ctx)
{
	setup_services();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb4_vip_echo_other_ip")
int tc_nodeport_lb4_vip_echo_other_ip_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct iphdr *l3;
	struct icmphdr *l4;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	assert(*status_code == CTX_ACT_OK);

	l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(*l3) > data_end)
		test_fatal("l3 out of bounds");
	l4 = (void *)l3 + sizeof(*l3);
	if ((void *)l4 + sizeof(*l4) > data_end)
		test_fatal("l4 out of bounds");

	assert(l3->saddr == CLIENT_IP);
	assert(l3->daddr == OTHER_IP);
	assert(l4->type == ICMP_ECHO);

	test_finish();
}

/* TCP to an unmatched port of the VIP is rejected. */
PKTGEN(PROG_TYPE, "tc_nodeport_lb4_vip_unmatched_reject")
int tc_nodeport_lb4_vip_unmatched_reject_pktgen(struct __ctx_buff *ctx)
{
	return build_tcp4(ctx, UNKNOWN_PORT);
}

SETUP(PROG_TYPE, "tc_nodeport_lb4_vip_unmatched_reject")
int tc_nodeport_lb4_vip_unmatched_reject_setup(struct __ctx_buff *ctx)
{
	setup_services();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb4_vip_unmatched_reject")
int tc_nodeport_lb4_vip_unmatched_reject_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct ethhdr *l2;
	struct iphdr *l3, *inner;
	struct icmphdr *l4;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	assert(*status_code == CTX_ACT_REDIRECT);

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(*l2) > data_end)
		test_fatal("l2 out of bounds");
	l3 = (void *)l2 + sizeof(*l2);
	if ((void *)l3 + sizeof(*l3) > data_end)
		test_fatal("l3 out of bounds");
	l4 = (void *)l3 + sizeof(*l3);
	if ((void *)l4 + sizeof(*l4) > data_end)
		test_fatal("l4 out of bounds");
	inner = (void *)l4 + sizeof(*l4);
	if ((void *)inner + sizeof(*inner) > data_end)
		test_fatal("inner l3 out of bounds");

	assert(memcmp(l2->h_source, (__u8 *)lb_mac, ETH_ALEN) == 0);
	assert(memcmp(l2->h_dest, (__u8 *)client_mac, ETH_ALEN) == 0);
	assert(l3->saddr == FRONTEND_IP);
	assert(l3->daddr == CLIENT_IP);
	assert(l3->protocol == IPPROTO_ICMP);
	assert(l4->type == ICMP_DEST_UNREACH);
	assert(l4->code == ICMP_PORT_UNREACH);
	assert(inner->saddr == CLIENT_IP);
	assert(inner->daddr == FRONTEND_IP);
	assert(inner->protocol == IPPROTO_TCP);

	test_finish();
}

/* TCP to the VIP's real frontend is still load-balanced to the backend.
 * DSR forwarding itself is covered by kpr_dsr_lb.h, so this only runs in SNAT
 * mode.
 */
#ifndef VIP_TEST_DSR
PKTGEN(PROG_TYPE, "tc_nodeport_lb4_vip_matched_port")
int tc_nodeport_lb4_vip_matched_port_pktgen(struct __ctx_buff *ctx)
{
	return build_tcp4(ctx, FRONTEND_PORT);
}

SETUP(PROG_TYPE, "tc_nodeport_lb4_vip_matched_port")
int tc_nodeport_lb4_vip_matched_port_setup(struct __ctx_buff *ctx)
{
	setup_services();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb4_vip_matched_port")
int tc_nodeport_lb4_vip_matched_port_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct iphdr *l3;
	struct tcphdr *l4;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	test_log("Status code: %u", *status_code);
	assert(*status_code == CTX_ACT_REDIRECT);

	l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(*l3) > data_end)
		test_fatal("l3 out of bounds");
	l4 = (void *)l3 + sizeof(*l3);
	if ((void *)l4 + sizeof(*l4) > data_end)
		test_fatal("l4 out of bounds");

	/* DNAT to the backend happened: the frontend matched. (The source is
	 * SNATed to the node, as the backend is remote and LB mode is SNAT.)
	 */
	assert(l3->protocol == IPPROTO_TCP);
	assert(l3->daddr == BACKEND_IP);
	assert(l4->dest == BACKEND_PORT);

	test_finish();
}
#endif /* !VIP_TEST_DSR */

/* ------------------------------------------------------------------------ */
/* IPv6                                                                     */
/* ------------------------------------------------------------------------ */

static __always_inline int build_echo6(struct __ctx_buff *ctx,
				       const union v6addr *daddr)
{
	struct pktgen builder;
	struct icmp6hdr *icmp6;
	struct ipv6hdr *ip6;
	void *data, *data_end;

	pktgen__init(&builder, ctx);

	icmp6 = pktgen__push_ipv6_icmp6_packet(&builder, (__u8 *)client_mac,
					       (__u8 *)lb_mac,
					       (__u8 *)client_ip6.addr,
					       (__u8 *)daddr->addr,
					       ICMPV6_ECHO_REQUEST);
	if (!icmp6)
		return TEST_ERROR;
	icmp6->icmp6_dataun.u_echo.identifier = ECHO_ID;
	icmp6->icmp6_dataun.u_echo.sequence = ECHO_SEQ;

	if (!pktgen__push_data(&builder, default_data, sizeof(default_data)))
		return TEST_ERROR;

	pktgen__finish(&builder);

	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	ip6 = data + sizeof(struct ethhdr);
	icmp6 = (void *)ip6 + sizeof(*ip6);
	if ((void *)icmp6 + ICMP_MSG_LEN > data_end)
		return TEST_ERROR;
	icmp6->icmp6_cksum = 0;
	icmp6->icmp6_cksum = icmp6_csum_check(ip6, icmp6);

	return 0;
}

static __always_inline int build_tcp6(struct __ctx_buff *ctx, __be16 dport)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);

	if (!pktgen__push_ipv6_tcp_packet(&builder, (__u8 *)client_mac,
					  (__u8 *)lb_mac,
					  (__u8 *)client_ip6.addr,
					  (__u8 *)frontend_ip6.addr,
					  CLIENT_PORT, dport))
		return TEST_ERROR;

	if (!pktgen__push_data(&builder, default_data, sizeof(default_data)))
		return TEST_ERROR;

	pktgen__finish(&builder);
	return 0;
}

PKTGEN(PROG_TYPE, "tc_nodeport_lb6_vip_echo_reply")
int tc_nodeport_lb6_vip_echo_reply_pktgen(struct __ctx_buff *ctx)
{
	return build_echo6(ctx, &frontend_ip6);
}

SETUP(PROG_TYPE, "tc_nodeport_lb6_vip_echo_reply")
int tc_nodeport_lb6_vip_echo_reply_setup(struct __ctx_buff *ctx)
{
	setup_services6();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb6_vip_echo_reply")
int tc_nodeport_lb6_vip_echo_reply_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct ethhdr *l2;
	struct ipv6hdr *l3;
	struct icmp6hdr *l4;
	char *payload;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	assert(*status_code == CTX_ACT_REDIRECT);

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(*l2) > data_end)
		test_fatal("l2 out of bounds");
	l3 = (void *)l2 + sizeof(*l2);
	if ((void *)l3 + sizeof(*l3) > data_end)
		test_fatal("l3 out of bounds");
	l4 = (void *)l3 + sizeof(*l3);
	if ((void *)l4 + ICMP_MSG_LEN > data_end)
		test_fatal("l4 out of bounds");
	payload = (void *)l4 + sizeof(*l4);

	assert(memcmp(l2->h_source, (__u8 *)lb_mac, ETH_ALEN) == 0);
	assert(memcmp(l2->h_dest, (__u8 *)client_mac, ETH_ALEN) == 0);

	assert(memcmp(&l3->saddr, frontend_ip6.addr, IPV6_ALEN) == 0);
	assert(memcmp(&l3->daddr, client_ip6.addr, IPV6_ALEN) == 0);
	assert(l3->nexthdr == IPPROTO_ICMPV6);
	assert(l3->hop_limit == IPDEFTTL);

	assert(l4->icmp6_type == ICMPV6_ECHO_REPLY);
	assert(l4->icmp6_code == 0);
	assert(l4->icmp6_dataun.u_echo.identifier == ECHO_ID);
	assert(l4->icmp6_dataun.u_echo.sequence == ECHO_SEQ);
	assert(memcmp(payload, default_data, sizeof(default_data)) == 0);
	assert(icmp6_csum_check(l3, l4) == 0);

	test_finish();
}

PKTGEN(PROG_TYPE, "tc_nodeport_lb6_vip_echo_other_ip")
int tc_nodeport_lb6_vip_echo_other_ip_pktgen(struct __ctx_buff *ctx)
{
	return build_echo6(ctx, &other_ip6);
}

SETUP(PROG_TYPE, "tc_nodeport_lb6_vip_echo_other_ip")
int tc_nodeport_lb6_vip_echo_other_ip_setup(struct __ctx_buff *ctx)
{
	setup_services6();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb6_vip_echo_other_ip")
int tc_nodeport_lb6_vip_echo_other_ip_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct ipv6hdr *l3;
	struct icmp6hdr *l4;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	assert(*status_code == CTX_ACT_OK);

	l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(*l3) > data_end)
		test_fatal("l3 out of bounds");
	l4 = (void *)l3 + sizeof(*l3);
	if ((void *)l4 + sizeof(*l4) > data_end)
		test_fatal("l4 out of bounds");

	assert(memcmp(&l3->saddr, client_ip6.addr, IPV6_ALEN) == 0);
	assert(memcmp(&l3->daddr, other_ip6.addr, IPV6_ALEN) == 0);
	assert(l4->icmp6_type == ICMPV6_ECHO_REQUEST);

	test_finish();
}

PKTGEN(PROG_TYPE, "tc_nodeport_lb6_vip_unmatched_reject")
int tc_nodeport_lb6_vip_unmatched_reject_pktgen(struct __ctx_buff *ctx)
{
	return build_tcp6(ctx, UNKNOWN_PORT);
}

SETUP(PROG_TYPE, "tc_nodeport_lb6_vip_unmatched_reject")
int tc_nodeport_lb6_vip_unmatched_reject_setup(struct __ctx_buff *ctx)
{
	setup_services6();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb6_vip_unmatched_reject")
int tc_nodeport_lb6_vip_unmatched_reject_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct ethhdr *l2;
	struct ipv6hdr *l3, *inner;
	struct icmp6hdr *l4;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	assert(*status_code == CTX_ACT_REDIRECT);

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(*l2) > data_end)
		test_fatal("l2 out of bounds");
	l3 = (void *)l2 + sizeof(*l2);
	if ((void *)l3 + sizeof(*l3) > data_end)
		test_fatal("l3 out of bounds");
	l4 = (void *)l3 + sizeof(*l3);
	if ((void *)l4 + sizeof(*l4) > data_end)
		test_fatal("l4 out of bounds");
	inner = (void *)l4 + sizeof(*l4);
	if ((void *)inner + sizeof(*inner) > data_end)
		test_fatal("inner l3 out of bounds");

	assert(memcmp(l2->h_source, (__u8 *)lb_mac, ETH_ALEN) == 0);
	assert(memcmp(l2->h_dest, (__u8 *)client_mac, ETH_ALEN) == 0);
	assert(memcmp(&l3->saddr, frontend_ip6.addr, IPV6_ALEN) == 0);
	assert(memcmp(&l3->daddr, client_ip6.addr, IPV6_ALEN) == 0);
	assert(l3->nexthdr == IPPROTO_ICMPV6);
	assert(l4->icmp6_type == ICMPV6_DEST_UNREACH);
	assert(l4->icmp6_code == ICMPV6_PORT_UNREACH);
	assert(memcmp(&inner->saddr, client_ip6.addr, IPV6_ALEN) == 0);
	assert(memcmp(&inner->daddr, frontend_ip6.addr, IPV6_ALEN) == 0);
	assert(inner->nexthdr == IPPROTO_TCP);

	test_finish();
}

#ifndef VIP_TEST_DSR
PKTGEN(PROG_TYPE, "tc_nodeport_lb6_vip_matched_port")
int tc_nodeport_lb6_vip_matched_port_pktgen(struct __ctx_buff *ctx)
{
	return build_tcp6(ctx, FRONTEND_PORT);
}

SETUP(PROG_TYPE, "tc_nodeport_lb6_vip_matched_port")
int tc_nodeport_lb6_vip_matched_port_setup(struct __ctx_buff *ctx)
{
	setup_services6();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb6_vip_matched_port")
int tc_nodeport_lb6_vip_matched_port_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;
	struct ipv6hdr *l3;
	struct tcphdr *l4;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	test_log("Status code: %u", *status_code);
	assert(*status_code == CTX_ACT_REDIRECT);

	l3 = data + sizeof(__u32) + sizeof(struct ethhdr);
	if ((void *)l3 + sizeof(*l3) > data_end)
		test_fatal("l3 out of bounds");
	l4 = (void *)l3 + sizeof(*l3);
	if ((void *)l4 + sizeof(*l4) > data_end)
		test_fatal("l4 out of bounds");

	/* See tc_nodeport_lb4_vip_matched_port. */
	assert(l3->nexthdr == IPPROTO_TCP);
	assert(memcmp(&l3->daddr, backend_ip6.addr, IPV6_ALEN) == 0);
	assert(l4->dest == BACKEND_PORT);

	test_finish();
}
#endif /* !VIP_TEST_DSR */
