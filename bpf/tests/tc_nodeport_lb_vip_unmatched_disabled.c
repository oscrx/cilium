// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* With enable_lb_vip_echo_reply and enable_lb_vip_unmatched_reject at their
 * defaults (off), ICMP echo requests to a VIP with a wildcard entry are passed
 * on as before, and traffic to an unmatched port is dropped as before.
 */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

#define ENABLE_IPV4			1
#define ENABLE_IPV6			1

#define CLIENT_IP	v4_ext_one
#define CLIENT_PORT	tcp_src_one
#define FRONTEND_IP	v4_svc_two
#define FRONTEND_PORT	tcp_svc_two
#define UNKNOWN_PORT	__bpf_htons(444)

static volatile const __u8 *client_mac = mac_one;
static volatile const __u8 *lb_mac = mac_host;

static const union v6addr client_ip6 = { .addr = v6_ext_node_one_addr };
static const union v6addr frontend_ip6 = { .addr = v6_svc_one_addr };

#include "lib/bpf_host.h"

ASSIGN_CONFIG(bool, enable_ipv4, true)
ASSIGN_CONFIG(bool, enable_ipv6, true)
ASSIGN_CONFIG(bool, enable_nodeport, true)
ASSIGN_CONFIG(bool, enable_no_service_endpoints_routable, true)

#include "lib/ipcache.h"
#include "lib/lb.h"

static __always_inline void setup_services(void)
{
	lb_v4_add_service(FRONTEND_IP, FRONTEND_PORT, IPPROTO_TCP, 0, 1);
	lb_v4_add_service(FRONTEND_IP, LB_SVC_WILDCARD_DPORT,
			  LB_SVC_WILDCARD_PROTO, 0, 1);
	lb_v6_add_service(&frontend_ip6, FRONTEND_PORT, IPPROTO_TCP, 0, 2);
	lb_v6_add_service(&frontend_ip6, LB_SVC_WILDCARD_DPORT,
			  LB_SVC_WILDCARD_PROTO, 0, 2);
}

static __always_inline int check_status(const struct __ctx_buff *ctx,
					__u32 exp_status, __u8 exp_proto,
					bool ipv6)
{
	void *data, *data_end;
	__u32 *status_code;
	struct ethhdr *l2;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	test_log("Status code: %u, exp %u", *status_code, exp_status);
	assert(*status_code == exp_status);

	l2 = data + sizeof(__u32);
	if ((void *)l2 + sizeof(*l2) > data_end)
		test_fatal("l2 out of bounds");
	/* Not turned around. */
	assert(memcmp(l2->h_source, (__u8 *)client_mac, ETH_ALEN) == 0);

	if (ipv6) {
		struct ipv6hdr *l3 = (void *)l2 + sizeof(*l2);

		if ((void *)l3 + sizeof(*l3) > data_end)
			test_fatal("l3 out of bounds");
		assert(memcmp(&l3->daddr, frontend_ip6.addr, IPV6_ALEN) == 0);
		assert(l3->nexthdr == exp_proto);
		if (exp_proto == IPPROTO_ICMPV6) {
			struct icmp6hdr *l4 = (void *)l3 + sizeof(*l3);

			if ((void *)l4 + sizeof(*l4) > data_end)
				test_fatal("l4 out of bounds");
			assert(l4->icmp6_type == ICMPV6_ECHO_REQUEST);
		}
	} else {
		struct iphdr *l3 = (void *)l2 + sizeof(*l2);

		if ((void *)l3 + sizeof(*l3) > data_end)
			test_fatal("l3 out of bounds");
		assert(l3->daddr == FRONTEND_IP);
		assert(l3->protocol == exp_proto);
		if (exp_proto == IPPROTO_ICMP) {
			struct icmphdr *l4 = (void *)l3 + sizeof(*l3);

			if ((void *)l4 + sizeof(*l4) > data_end)
				test_fatal("l4 out of bounds");
			assert(l4->type == ICMP_ECHO);
		}
	}

	test_finish();
}

PKTGEN(PROG_TYPE, "tc_nodeport_lb4_vip_echo_disabled")
int tc_nodeport_lb4_vip_echo_disabled_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	if (!pktgen__push_ipv4_icmp_packet(&builder, (__u8 *)client_mac,
					   (__u8 *)lb_mac, CLIENT_IP,
					   FRONTEND_IP, ICMP_ECHO))
		return TEST_ERROR;
	if (!pktgen__push_data(&builder, default_data, sizeof(default_data)))
		return TEST_ERROR;
	pktgen__finish(&builder);
	return 0;
}

SETUP(PROG_TYPE, "tc_nodeport_lb4_vip_echo_disabled")
int tc_nodeport_lb4_vip_echo_disabled_setup(struct __ctx_buff *ctx)
{
	setup_services();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb4_vip_echo_disabled")
int tc_nodeport_lb4_vip_echo_disabled_check(const struct __ctx_buff *ctx)
{
	return check_status(ctx, CTX_ACT_OK, IPPROTO_ICMP, false);
}

PKTGEN(PROG_TYPE, "tc_nodeport_lb4_vip_unmatched_drop")
int tc_nodeport_lb4_vip_unmatched_drop_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	if (!pktgen__push_ipv4_tcp_packet(&builder, (__u8 *)client_mac,
					  (__u8 *)lb_mac, CLIENT_IP, FRONTEND_IP,
					  CLIENT_PORT, UNKNOWN_PORT))
		return TEST_ERROR;
	if (!pktgen__push_data(&builder, default_data, sizeof(default_data)))
		return TEST_ERROR;
	pktgen__finish(&builder);
	return 0;
}

SETUP(PROG_TYPE, "tc_nodeport_lb4_vip_unmatched_drop")
int tc_nodeport_lb4_vip_unmatched_drop_setup(struct __ctx_buff *ctx)
{
	setup_services();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb4_vip_unmatched_drop")
int tc_nodeport_lb4_vip_unmatched_drop_check(const struct __ctx_buff *ctx)
{
	return check_status(ctx, CTX_ACT_DROP, IPPROTO_TCP, false);
}

PKTGEN(PROG_TYPE, "tc_nodeport_lb6_vip_echo_disabled")
int tc_nodeport_lb6_vip_echo_disabled_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	if (!pktgen__push_ipv6_icmp6_packet(&builder, (__u8 *)client_mac,
					    (__u8 *)lb_mac,
					    (__u8 *)client_ip6.addr,
					    (__u8 *)frontend_ip6.addr,
					    ICMPV6_ECHO_REQUEST))
		return TEST_ERROR;
	if (!pktgen__push_data(&builder, default_data, sizeof(default_data)))
		return TEST_ERROR;
	pktgen__finish(&builder);
	return 0;
}

SETUP(PROG_TYPE, "tc_nodeport_lb6_vip_echo_disabled")
int tc_nodeport_lb6_vip_echo_disabled_setup(struct __ctx_buff *ctx)
{
	setup_services();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb6_vip_echo_disabled")
int tc_nodeport_lb6_vip_echo_disabled_check(const struct __ctx_buff *ctx)
{
	return check_status(ctx, CTX_ACT_OK, IPPROTO_ICMPV6, true);
}

PKTGEN(PROG_TYPE, "tc_nodeport_lb6_vip_unmatched_drop")
int tc_nodeport_lb6_vip_unmatched_drop_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	if (!pktgen__push_ipv6_tcp_packet(&builder, (__u8 *)client_mac,
					  (__u8 *)lb_mac,
					  (__u8 *)client_ip6.addr,
					  (__u8 *)frontend_ip6.addr,
					  CLIENT_PORT, UNKNOWN_PORT))
		return TEST_ERROR;
	if (!pktgen__push_data(&builder, default_data, sizeof(default_data)))
		return TEST_ERROR;
	pktgen__finish(&builder);
	return 0;
}

SETUP(PROG_TYPE, "tc_nodeport_lb6_vip_unmatched_drop")
int tc_nodeport_lb6_vip_unmatched_drop_setup(struct __ctx_buff *ctx)
{
	setup_services();
	return netdev_receive_packet(ctx);
}

CHECK(PROG_TYPE, "tc_nodeport_lb6_vip_unmatched_drop")
int tc_nodeport_lb6_vip_unmatched_drop_check(const struct __ctx_buff *ctx)
{
	return check_status(ctx, CTX_ACT_DROP, IPPROTO_TCP, true);
}
