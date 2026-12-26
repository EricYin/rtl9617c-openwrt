// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * RTL9617C L3 multicast routing (ipmr / ip6mr MFC) hardware offload.
 *
 * Bridges Linux multicast routing proxies (omcproxy, igmpproxy, smcroute)
 * onto the RTL9617C L3FE Hash -> L2FE -> L2TM(port 11) -> NI_HV_MCE ->
 * L2FE ARB MC FIB hardware replication pipeline:
 *
 *   1. A FIB notifier on RTNL_FAMILY_IPMR / RTNL_FAMILY_IP6MR tracks active
 *      VIFs and MFC (S,G) / (*,G) routes with proper mr_cache_hold() lifetime.
 *   2. NF_INET_FORWARD hooks (priority INT_MAX, after firewall filtering)
 *      capture the 5-tuple of routed IPv4/IPv6 multicast packets when
 *      mcast_hw=1 and at least one MFC route exists.
 *   3. A workqueue running under rtnl_lock() + fe->lock resolves the egress
 *      L3 VIF to its physical NI port mask:
 *        - Bridge egress with igmp_snooping=1: use exact IPv4 MDB
 *          membership for WFO and switchdev port masks elsewhere.
 *        - Bridge egress with igmp_snooping=0: all active forwarding NI lower
 *          ports (falling back to CPU if any active forwarding lower port is
 *          unsupported, or if the bridge host joined the group).
 *        - Standalone NI / VLAN egress: single replication-capable port.
 *   4. An L3FE Hash entry (RTL_FE_RULE_IPV4 / RTL_FE_RULE_IPV6, MC=1,
 *      DEEPQ=0, MAC_DA_IDX_VLD=0, L3_IF_VLD=1, SMAC_TRANS=0, IP_TTL_DEC=1)
 *      points at a per-flow MCE/ARB MC FIB group.  Wireless membership changes
 *      require a fresh hash and PE generation. Hardware packet/byte counters and
 *      activity age feed back into mr_mfc stats so proxies do not expire
 *      active offloaded streams.
 */

#include <linux/debugfs.h>
#include <linux/etherdevice.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jiffies.h>
#include <linux/mroute.h>
#include <linux/mroute6.h>
#include <linux/mroute_base.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/soc/realtek/rtl9617c-bridge.h>
#include <linux/spinlock.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/workqueue.h>
#include <net/fib_notifier.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include <net/pkt_cls.h>

#include "fe_priv.h"
#include "fe_mcast.h"
#include "fe_mcast_l3.h"
#include "rtl9617c_itu.h"

#define FE_MCAST_L3_PENDING	128
#define FE_MCAST_L3_MAX_FLOWS	256
#define FE_MCAST_L3_IDLE_SEC	30

struct rtl_fe_mcast_l3_vif {
	struct list_head list;
	u8 family;
	u32 tb_id;
	u16 vif_index;
	u16 vif_flags;
	int ifindex;
};

struct rtl_fe_mcast_l3_route {
	struct list_head list;
	u8 family;
	u32 tb_id;
	struct mr_mfc *mfc;
	u16 parent_vif;
	u16 minvif;
	u16 maxvif;
	u8 ttls[MAXVIFS];
	__be32 src4;
	__be32 dst4;
	struct in6_addr src6;
	struct in6_addr dst6;
	u32 offload_flows;
};

struct rtl_fe_mcast_l3_ev {
	struct list_head list;
	unsigned long event;
	u8 family;
	u32 tb_id;
	u16 vif_index;
	u16 vif_flags;
	int ifindex;
	struct mr_mfc *mfc;
	u16 parent_vif;
	u16 minvif;
	u16 maxvif;
	u8 ttls[MAXVIFS];
	__be32 src4;
	__be32 dst4;
	struct in6_addr src6;
	struct in6_addr dst6;
	bool valid;
};

struct rtl_fe_mcast_l3_pkt {
	bool is_bridge;
	u8 family;
	u8 proto;
	u16 sport;
	u16 dport;
	int in_ifindex;
	int out_ifindex;
	u32 src[4];
	u32 dst[4];
	u32 epoch;
	u32 pon_gem;
	u64 pon_generation;
	u8 pon_tags;
	struct rtl9617c_bridge_tag pon_tag[2];
	u8 src_mac[ETH_ALEN];
	u8 dmac[ETH_ALEN];
};

struct rtl_fe_mcast_l3_meta {
	bool is_bridge;
	u8 channel;
	u8 radios;
	struct rtl_mc_radio_set set[RTL_MC_RADIOS];
	struct rtl_fe_mcast_l3_route *route;
	struct mr_mfc *mfc;
	u8 family;
	u8 proto;
	u16 sport;
	u16 dport;
	int in_ifindex;
	int out_ifindex;
	u32 src[4];
	u32 dst[4];
	u8 src_mac[ETH_ALEN];
	u8 dmac[ETH_ALEN];
	u8 smac[ETH_ALEN];
	unsigned int mtu;
	u8 ports[RTL_FE_MCAST_MASK_BYTES];
	u8 in_vlan_cnt;
	u8 out_vlan_cnt;
	struct rtl_fe_vlan in_vlan[2];
	struct rtl_fe_vlan out_vlan[2];
	u32 pon_gem;
	u64 pon_generation;
	unsigned long last_hw_hit;
};

struct rtl_fe_mcast_l3_egress {
	u8 radios;
	struct rtl_mc_radio_set set[RTL_MC_RADIOS];
	struct net_device *out_dev;
	struct rtl_fe_port *first_port;
	u8 ports[RTL_FE_MCAST_MASK_BYTES];
	u8 vlan_cnt;
	struct rtl_fe_vlan vlan[2];
	u8 smac[ETH_ALEN];
	unsigned int mtu;
};

struct rtl_fe_mcast_l3 {
	DECLARE_BITMAP(channels, RTL_MC_CHANNELS);
	struct {
		rtl_mc_update_t update;
		void *ctx;
	} radio[RTL_MC_RADIOS];
	struct rtl_fe *fe;
	struct delayed_work work;
	struct notifier_block fib_nb;
	struct notifier_block netdev_nb;
	struct nf_hook_ops hooks[2];
	spinlock_t ev_lock;
	struct list_head events;
	spinlock_t pkt_lock;
	unsigned int read;
	unsigned int write;
	struct rtl_fe_mcast_l3_pkt pending[FE_MCAST_L3_PENDING];
	struct list_head vifs;
	struct list_head routes;
	atomic_t route_count;
	atomic_t epoch;
	atomic_t flush;
	bool stopping;
	u64 learned;
	u64 updates;
	u64 rejects;
	u64 drops;
};

static bool rtl_fe_mcast_l3_port_test(const u8 ports[RTL_FE_MCAST_MASK_BYTES],
				      unsigned int port)
{
	return !!(ports[port / RTL_FE_MCAST_BITS_PER_BYTE] &
		  BIT(port % RTL_FE_MCAST_BITS_PER_BYTE));
}

static void rtl_fe_mcast_l3_port_set(u8 ports[RTL_FE_MCAST_MASK_BYTES],
				     unsigned int port)
{
	ports[port / RTL_FE_MCAST_BITS_PER_BYTE] |=
		BIT(port % RTL_FE_MCAST_BITS_PER_BYTE);
}

static bool rtl_fe_mcast_l3_mask_empty(const u8 ports[RTL_FE_MCAST_MASK_BYTES])
{
	unsigned int i;

	for (i = 0; i < RTL_FE_MCAST_MASK_BYTES; i++)
		if (ports[i])
			return false;
	return true;
}

static bool rtl_fe_mcast_l3_host_joined(struct net_device *brdev, const u8 *mac)
{
	struct netdev_hw_addr *ha;
	bool joined = false;

	if (!brdev)
		return false;
	netif_addr_lock_bh(brdev);
	netdev_for_each_mc_addr(ha, brdev) {
		if (ether_addr_equal(ha->addr, mac)) {
			joined = true;
			break;
		}
	}
	netif_addr_unlock_bh(brdev);
	return joined;
}

static struct net_device *
rtl_fe_mcast_l3_unwrap_vlans(struct net_device *dev, struct rtl_fe_vlan vlan[2],
			     u8 *count)
{
	u8 cnt = 0;
	int tpid;

	memset(vlan, 0, 2 * sizeof(*vlan));
	while (is_vlan_dev(dev)) {
		if (cnt == 2)
			return NULL;
		tpid = rtl_fe_vlan_tpid(vlan_dev_vlan_proto(dev));
		if (tpid < 0)
			return NULL;
		vlan[1] = vlan[0];
		vlan[0] = (struct rtl_fe_vlan){
			.vid = vlan_dev_vlan_id(dev),
			.tpid = tpid,
		};
		cnt++;
		dev = vlan_dev_real_dev(dev);
	}
	*count = cnt;
	return dev;
}

static bool rtl_fe_mcast_l3_vlans_equal(const struct rtl_fe_vlan a[2], u8 ca,
					const struct rtl_fe_vlan b[2], u8 cb)
{
	unsigned int i;

	if (ca != cb)
		return false;
	for (i = 0; i < ca; i++) {
		if (a[i].vid != b[i].vid || a[i].tpid != b[i].tpid)
			return false;
	}
	return true;
}

static bool rtl_fe_mcast_l3_port_ready(const struct rtl_fe_port *port)
{
	return port && !port->retired && port->bindings &&
	       tc_can_offload(port->netdev) &&
	       netif_running(port->netdev) && netif_carrier_ok(port->netdev) &&
	       (port->source != FE_SOURCE_PON || port->fe->pon_attached);
}

static struct rtl_fe_mcast_l3_vif *
rtl_fe_mcast_l3_vif_find(struct rtl_fe_mcast_l3 *l3, u8 family, u32 tb_id,
			 u16 vif_index)
{
	struct rtl_fe_mcast_l3_vif *vif;

	list_for_each_entry(vif, &l3->vifs, list) {
		if (vif->family == family && vif->tb_id == tb_id &&
		    vif->vif_index == vif_index)
			return vif;
	}
	return NULL;
}

static bool rtl_fe_mcast_l3_snapshot_mfc(struct rtl_fe_mcast_l3_ev *ev,
					 u8 family, struct mr_mfc *mfc)
{
	bool wild = false;

	if (mfc->mfc_un.res.minvif < 0 || mfc->mfc_un.res.maxvif < 0)
		return false;
	ev->parent_vif = mfc->mfc_parent;
	ev->minvif = min_t(int, mfc->mfc_un.res.minvif, MAXVIFS);
	ev->maxvif = min_t(int, mfc->mfc_un.res.maxvif, MAXVIFS);
	memcpy(ev->ttls, mfc->mfc_un.res.ttls, sizeof(ev->ttls));
	if (family == RTNL_FAMILY_IPMR) {
#ifdef CONFIG_IP_MROUTE
		struct mfc_cache *c = (struct mfc_cache *)mfc;

		ev->src4 = c->mfc_origin;
		ev->dst4 = c->mfc_mcastgrp;
		wild = ev->src4 == htonl(INADDR_ANY);
#endif
	} else {
#ifdef CONFIG_IPV6_MROUTE
		struct mfc6_cache *c6 = (struct mfc6_cache *)mfc;

		ev->src6 = c6->mf6c_origin;
		ev->dst6 = c6->mf6c_mcastgrp;
		wild = ipv6_addr_any(&ev->src6);
#endif
	}
	if (!wild && ev->parent_vif == ALL_VIFS)
		return false;
	return true;
}

static void rtl_fe_mcast_l3_route_apply_mfc(struct rtl_fe_mcast_l3_route *r,
					    const struct rtl_fe_mcast_l3_ev *ev)
{
	r->parent_vif = ev->parent_vif;
	r->minvif = ev->minvif;
	r->maxvif = ev->maxvif;
	memcpy(r->ttls, ev->ttls, sizeof(r->ttls));
	r->src4 = ev->src4;
	r->dst4 = ev->dst4;
	r->src6 = ev->src6;
	r->dst6 = ev->dst6;
}

static struct rtl_fe_mcast_l3_route *
rtl_fe_mcast_l3_route_find_mfc(struct rtl_fe_mcast_l3 *l3, u8 family, u32 tb_id,
			       const struct mr_mfc *mfc)
{
	struct rtl_fe_mcast_l3_route *r;

	list_for_each_entry(r, &l3->routes, list) {
		if (r->family == family && r->tb_id == tb_id && r->mfc == mfc)
			return r;
	}
	return NULL;
}

static void rtl_fe_mcast_l3_detach_route_flows(struct rtl_fe *fe,
					       struct rtl_fe_mcast_l3_route *r)
{
	struct rtl_fe_flow *flow, *next;

	list_for_each_entry_safe(flow, next, &fe->mcast_l3_flows,
				 mcast_l3_list) {
		struct rtl_fe_mcast_l3_meta *meta = flow->mcast_l3_meta;

		if (!meta || meta->route != r)
			continue;
		meta->route = NULL;
		if (!flow->deleting)
			rtl_fe_delete(fe, flow);
	}
	r->offload_flows = 0;
	r->mfc->mfc_flags &= ~MFC_OFFLOAD;
}

static void rtl_fe_mcast_l3_route_delete(struct rtl_fe_mcast_l3 *l3,
					 struct rtl_fe_mcast_l3_route *r)
{
	rtl_fe_mcast_l3_detach_route_flows(l3->fe, r);
	list_del(&r->list);
	atomic_dec(&l3->route_count);
	mr_cache_put(r->mfc);
	kfree(r);
}

static void rtl_fe_mcast_l3_process_event(struct rtl_fe_mcast_l3 *l3,
					  struct rtl_fe_mcast_l3_ev *ev)
{
	struct rtl_fe_mcast_l3_vif *vif;
	struct rtl_fe_mcast_l3_route *r;

	switch (ev->event) {
	case FIB_EVENT_VIF_ADD:
		vif = rtl_fe_mcast_l3_vif_find(l3, ev->family, ev->tb_id,
					       ev->vif_index);
		if (!vif) {
			vif = kzalloc(sizeof(*vif), GFP_KERNEL);
			if (!vif)
				break;
			vif->family = ev->family;
			vif->tb_id = ev->tb_id;
			vif->vif_index = ev->vif_index;
			list_add_tail(&vif->list, &l3->vifs);
		}
		vif->vif_flags = ev->vif_flags;
		vif->ifindex = ev->ifindex;
		break;

	case FIB_EVENT_VIF_DEL:
		vif = rtl_fe_mcast_l3_vif_find(l3, ev->family, ev->tb_id,
					       ev->vif_index);
		if (vif) {
			list_del(&vif->list);
			kfree(vif);
		}
		atomic_inc(&l3->epoch);
		break;

	case FIB_EVENT_ENTRY_ADD:
	case FIB_EVENT_ENTRY_REPLACE:
		if (!ev->mfc)
			break;
		r = rtl_fe_mcast_l3_route_find_mfc(l3, ev->family, ev->tb_id,
						   ev->mfc);
		if (!ev->valid) {
			if (r)
				rtl_fe_mcast_l3_route_delete(l3, r);
			break;
		}
		if (r) {
			rtl_fe_mcast_l3_route_apply_mfc(r, ev);
			mr_cache_put(ev->mfc);
			ev->mfc = NULL;
			break;
		}
		r = kzalloc(sizeof(*r), GFP_KERNEL);
		if (!r)
			break;
		r->family = ev->family;
		r->tb_id = ev->tb_id;
		r->mfc = ev->mfc;
		ev->mfc = NULL; /* ownership transferred to route */
		rtl_fe_mcast_l3_route_apply_mfc(r, ev);
		list_add_tail(&r->list, &l3->routes);
		atomic_inc(&l3->route_count);
		break;

	case FIB_EVENT_ENTRY_DEL:
		if (!ev->mfc)
			break;
		r = rtl_fe_mcast_l3_route_find_mfc(l3, ev->family, ev->tb_id,
						   ev->mfc);
		if (r)
			rtl_fe_mcast_l3_route_delete(l3, r);
		break;
	}

	if (ev->mfc)
		mr_cache_put(ev->mfc);
	kfree(ev);
}

static bool rtl_fe_mcast_l3_in_vif_match(struct rtl_fe_mcast_l3 *l3,
					 const struct rtl_fe_mcast_l3_route *r,
					 int in_ifindex)
{
	struct rtl_fe_mcast_l3_vif *in_vif;

	if (r->parent_vif == ALL_VIFS)
		return true;
	in_vif = rtl_fe_mcast_l3_vif_find(l3, r->family, r->tb_id,
					  r->parent_vif);
	return in_vif && in_vif->ifindex == in_ifindex;
}

static int rtl_fe_mcast_l3_addr_match(const struct rtl_fe_mcast_l3_route *r,
				      u8 family, __be32 src4, __be32 dst4,
				      const struct in6_addr *src6,
				      const struct in6_addr *dst6)
{
	if (family == RTNL_FAMILY_IPMR) {
		if (r->dst4 != dst4)
			return 0;
		if (r->src4 == src4)
			return 2;
		if (r->src4 == htonl(INADDR_ANY))
			return 1;
		return 0;
	}
	if (!ipv6_addr_equal(&r->dst6, dst6))
		return 0;
	if (ipv6_addr_equal(&r->src6, src6))
		return 2;
	if (ipv6_addr_any(&r->src6))
		return 1;
	return 0;
}

static struct rtl_fe_mcast_l3_route *
rtl_fe_mcast_l3_match_route(struct rtl_fe_mcast_l3 *l3,
			    const struct rtl_fe_mcast_l3_pkt *pkt)
{
	struct rtl_fe_mcast_l3_route *r, *wild = NULL;
	__be32 src4 = htonl(pkt->src[3]), dst4 = htonl(pkt->dst[3]);
	struct in6_addr src6, dst6;
	unsigned int i;
	int match;

	if (pkt->family == RTNL_FAMILY_IP6MR) {
		for (i = 0; i < 4; i++) {
			src6.s6_addr32[i] = htonl(pkt->src[i]);
			dst6.s6_addr32[i] = htonl(pkt->dst[i]);
		}
	}

	list_for_each_entry(r, &l3->routes, list) {
		if (r->family != pkt->family)
			continue;
		match = rtl_fe_mcast_l3_addr_match(r, pkt->family, src4, dst4,
						   &src6, &dst6);
		if (!match || (match == 1 && wild))
			continue;
		if (!rtl_fe_mcast_l3_in_vif_match(l3, r, pkt->in_ifindex))
			continue;
		if (match == 2)
			return r;
		wild = r;
	}
	return wild;
}

/* All channel allocation and callbacks run under fe->lock. */
static void rtl_mc_withdraw(struct rtl_fe_mcast_l3 *l3, unsigned int channel,
			    unsigned int mask)
{
	unsigned int i;

	for (i = 0; i < RTL_MC_RADIOS; i++)
		if ((mask & BIT(i)) && l3->radio[i].update)
			l3->radio[i].update(l3->radio[i].ctx, channel, NULL, false);
}

int rtl_fe_mcast_l3_radio(struct rtl_fe *fe, unsigned int slot,
			  rtl_mc_update_t update, void *ctx)
{
	struct rtl_fe_mcast_l3 *l3;
	int ret = 0;

	if (!fe || slot >= RTL_MC_RADIOS)
		return -ENODEV;
	mutex_lock(&fe->lock);
	l3 = fe->mcast_l3;
	if (IS_ERR_OR_NULL(l3) || (update && READ_ONCE(l3->stopping))) {
		ret = -ENODEV;
		goto out;
	}
	if (update && l3->radio[slot].update) {
		ret = -EBUSY;
		goto out;
	}
	if (!update) {
		struct rtl_fe_flow *flow, *next;

		/* Only NI detach may withdraw a slot without an owner. */
		if (!l3->radio[slot].update || (ctx && ctx != l3->radio[slot].ctx))
			goto out;
		list_for_each_entry_safe(flow, next, &fe->mcast_l3_flows,
					 mcast_l3_list) {
			struct rtl_fe_mcast_l3_meta *meta = flow->mcast_l3_meta;
			unsigned int channel;

			if (!meta || !(meta->radios & BIT(slot)))
				continue;
			channel = meta->channel;
			ret = rtl_fe_delete(fe, flow);
			if (ret)
				dev_warn(fe->dev, "WFO channel %u teardown pending (%d)\n",
					 channel, ret);
		}
	}
	l3->radio[slot].ctx = update ? ctx : NULL;
	l3->radio[slot].update = update;
	rtl_fe_mcast_l3_invalidate(fe, false);
out:
	mutex_unlock(&fe->lock);
	return ret;
}

static int rtl_mc_peer_slot(struct rtl_fe *fe, struct rtl_fe_port *p,
			    const u8 *mac)
{
	struct rtl_fe_wifi_peer *peer;

	if (!p->wifi_id || !is_valid_ether_addr(mac))
		return -ENOENT;
	list_for_each_entry(peer, &fe->wifi_peers, list)
		if (peer->port == p && ether_addr_equal(peer->address, mac) &&
		    peer->destination >= 20 && peer->destination < 20 + RTL_MC_RADIOS)
			return peer->destination - 20;
	return -ENOENT;
}

static bool rtl_mc_resolve(struct rtl_fe *fe, struct net_device *brdev,
			   struct net_device *in_dev, struct rtl_fe_port *in,
			   const struct rtl_mc_key *key,
			   struct rtl_fe_mcast_l3_egress *eg,
			   bool is_bridge)
{
	struct rtl_mc_member members[RTL_MC_MEMBERS] = {};
	struct rtl_fe_mcast_l3 *l3 = fe->mcast_l3;
	bool have_wired = false;
	int i, j, n;

	if (is_bridge && in->wifi_id)
		return false;

	n = br_rtl9617c_mc_members(brdev, key, members);
	for (i = 0; i < n; i++) {
		struct net_device *dev = __dev_get_by_index(dev_net(brdev),
								 members[i].ifindex);
		struct rtl_mc_radio_set *set;
		struct rtl_fe_vlan vlan[2];
		struct net_device *real;
		struct rtl_fe_port *p;
		u8 vlan_cnt = 0;
		int slot;

		if (!dev || netdev_master_upper_dev_get(dev) != brdev ||
		    !netif_running(dev) || !netif_carrier_ok(dev))
			return false;
		real = rtl_fe_mcast_l3_unwrap_vlans(dev, vlan, &vlan_cnt);
		p = real ? rtl_fe_port_find(fe, real) : NULL;
		if (!rtl_fe_mcast_l3_port_ready(p) || real == fe->itu_netdev)
			return false;
		if (p == in) {
			if (is_bridge && rtl_fe_mcast_can_replicate(p) &&
			    dev == in_dev &&
			    !br_port_flag_is_set(dev, BR_HAIRPIN_MODE))
				continue;
			return false;
		}
		if (rtl_fe_mcast_can_replicate(p)) {
			if (!rtl_fe_is_lan_dest(p->source) ||
			    !is_zero_ether_addr(members[i].addr))
				return false;
			/* A bridge can have an idle AP and an entirely wired
			 * group. Preserve the common wired egress tag stack.
			 */
			if (have_wired &&
			    !rtl_fe_mcast_l3_vlans_equal(eg->vlan, eg->vlan_cnt,
							 vlan, vlan_cnt))
				return false;
			memcpy(eg->vlan, vlan, sizeof(eg->vlan));
			eg->vlan_cnt = vlan_cnt;
			have_wired = true;
			rtl_fe_mcast_l3_port_set(eg->ports, p->source);
			eg->first_port = p;
			continue;
		}
		if (vlan_cnt)
			return false;
		slot = rtl_mc_peer_slot(fe, p, members[i].addr);
		if (slot < 0 || !l3->radio[slot].update)
			return false;
		for (j = 0; j < i; j++)
			if (ether_addr_equal(members[j].addr, members[i].addr))
				return false;
		set = &eg->set[slot];
		if (set->count >= RTL_MC_STATIONS)
			return false;
		set->bridge = brdev->ifindex;
		set->key = *key;
		set->sta[set->count++] = members[i];
		eg->radios |= BIT(slot);
		rtl_fe_mcast_l3_port_set(eg->ports, 20 + slot);
		if (!eg->first_port)
			eg->first_port = p;
	}
	/* The same L3 rewrite applies to every MCE member. PE1 only
	 * accepts untagged frames, regardless of the MDB iteration order.
	 */
	if (eg->radios && (eg->vlan_cnt || in->wifi_id || brdev->mtu > ETH_DATA_LEN))
		return false;
	return n > 0 && eg->first_port && !rtl_fe_mcast_l3_mask_empty(eg->ports);
}

static int rtl_mc_publish(struct rtl_fe_mcast_l3 *l3, unsigned int channel,
			  const struct rtl_fe_mcast_l3_egress *eg, bool fe_hit)
{
	unsigned int i;

	for (i = 0; i < RTL_MC_RADIOS; i++) {
		if (!(eg->radios & BIT(i)))
			continue;
		if (!l3->radio[i].update ||
		    l3->radio[i].update(l3->radio[i].ctx, channel, &eg->set[i], fe_hit))
			return -EAGAIN;
	}
	return 0;
}

static struct rtl_mc_key rtl_mc_make_key(u8 family, u8 proto, u32 src, u32 dst,
					  u16 sport, u16 dport)
{
	if (family != RTNL_FAMILY_IPMR || proto != IPPROTO_UDP || !src ||
	    src >= 0xe0000000U || dst < 0xe0000100U || dst >= 0xf0000000U ||
	    !dport)
		return (struct rtl_mc_key){};
	return (struct rtl_mc_key){ .source = src, .group = dst,
				   .sport = sport, .dport = dport };
}

static int rtl_mc_alloc_channel(struct rtl_fe_mcast_l3 *l3,
				const struct rtl_mc_key *key)
{
	struct rtl_fe_flow *flow;
	unsigned int channel;

	list_for_each_entry(flow, &l3->fe->mcast_l3_flows, mcast_l3_list) {
		struct rtl_fe_mcast_l3_meta *m = flow->mcast_l3_meta;

		if (m && m->channel < RTL_MC_CHANNELS &&
		    m->src[3] == key->source && m->dst[3] == key->group &&
		    m->sport == key->sport && m->dport == key->dport)
			return -EEXIST;
	}
	channel = find_first_zero_bit(l3->channels, RTL_MC_CHANNELS);
	if (channel >= RTL_MC_CHANNELS)
		return -ENOSPC;
	__set_bit(channel, l3->channels);
	return channel;
}

static bool rtl_fe_mcast_l3_resolve_bridge(struct rtl_fe *fe,
					   struct net_device *brdev,
					   const u8 *dmac, const struct rtl_mc_key *key,
					   struct rtl_fe_port *in_port,
					   struct rtl_fe_mcast_l3_egress *eg)
{
	u8 mdb_ports[RTL_FE_MCAST_MASK_BYTES] = { };
	struct rtl_fe_mcast_l3 *l3 = fe->mcast_l3;
	bool snooping, blocked, have_vlan = false;
	struct net_device *lower;
	struct list_head *iter;

	if (br_vlan_enabled(brdev))
		return false;
	if (rtl_fe_mcast_l3_host_joined(brdev, dmac))
		return false;

	snooping = br_multicast_enabled(brdev);
	if (snooping) {
		/* Switchdev notifications are deferred and multiple IPv4
		 * groups share a MAC. Never infer an empty Wi-Fi listener
		 * list from a cached wired-only mask.
		 */
		if (key->source && l3 && (l3->radio[0].update || l3->radio[1].update)) {
			netdev_for_each_lower_dev(brdev, lower, iter) {
				struct rtl_fe_port *p = rtl_fe_port_find(fe, lower);

				if (p && p->wifi_id)
					return rtl_mc_resolve(fe, brdev, NULL,
							      in_port, key, eg,
							      false);
			}
		}
		if (!rtl_fe_mcast_lookup_ports(fe, dev_net(brdev),
					       brdev->ifindex, dmac, 0,
					       mdb_ports, &blocked))
			return false;
		if (blocked)
			return false;
	}

	netdev_for_each_lower_dev(brdev, lower, iter) {
		struct rtl_fe_vlan lv[2];
		struct net_device *real;
		struct rtl_fe_port *p;
		u8 lcnt = 0;

		if (!netif_running(lower) || !netif_carrier_ok(lower))
			continue;
		rcu_read_lock();
		if (br_port_get_stp_state(lower) != BR_STATE_FORWARDING) {
			rcu_read_unlock();
			continue;
		}
		rcu_read_unlock();

		real = rtl_fe_mcast_l3_unwrap_vlans(lower, lv, &lcnt);
		p = real ? rtl_fe_port_find(fe, real) : NULL;

		/* With snooping, non-hw MDB members already block joined
		 * software ports.  Ignore unrelated lowers only in this mode.
		 * Flooding requires every forwarding lower to support
		 * replication.
		 */
		if (snooping && (!p || p->source >= RTL_FE_MCAST_PORTS ||
				 !rtl_fe_mcast_l3_port_test(mdb_ports, p->source)))
			continue;

		if (!rtl_fe_mcast_can_replicate(p) || p == in_port ||
		    !rtl_fe_mcast_l3_port_ready(p))
			return false;
		if (fe->itu_netdev && p->netdev == fe->itu_netdev)
			return false;

		if (!have_vlan) {
			memcpy(eg->vlan, lv, sizeof(eg->vlan));
			eg->vlan_cnt = lcnt;
			have_vlan = true;
		} else if (!rtl_fe_mcast_l3_vlans_equal(eg->vlan, eg->vlan_cnt,
							 lv, lcnt)) {
			return false;
		}

		if (!eg->first_port)
			eg->first_port = p;
		rtl_fe_mcast_l3_port_set(eg->ports, p->source);
	}

	return !rtl_fe_mcast_l3_mask_empty(eg->ports) && eg->first_port;
}

static bool rtl_fe_mcast_l3_resolve_egress(struct rtl_fe_mcast_l3 *l3,
					   struct rtl_fe_mcast_l3_route *r,
					   int in_ifindex,
					   struct rtl_fe_port *in_port,
					   const u8 *dmac, const struct rtl_mc_key *key,
					   struct rtl_fe_mcast_l3_egress *eg)
{
	struct rtl_fe *fe = l3->fe;
	struct rtl_fe_mcast_l3_vif *vif;
	struct net_device *out_dev = NULL;
	unsigned int ct, oif_count = 0;

	memset(eg, 0, sizeof(*eg));
	for (ct = r->minvif; ct < r->maxvif && ct < MAXVIFS; ct++) {
		if (r->ttls[ct] >= 255)
			continue;
		/* Custom TTL thresholds > 1 cannot be enforced by TTL-1 alone. */
		if (r->ttls[ct] > 1)
			return false;
		vif = rtl_fe_mcast_l3_vif_find(l3, r->family, r->tb_id, ct);
		if (!vif || !vif->ifindex)
			return false;
		if (vif->ifindex == in_ifindex)
			continue;
		if (vif->vif_flags & (VIFF_TUNNEL | VIFF_REGISTER))
			return false;
		out_dev = __dev_get_by_index(&init_net, vif->ifindex);
		if (!out_dev || !netif_running(out_dev) ||
		    !netif_carrier_ok(out_dev))
			return false;
		oif_count++;
		/* Single egress L3 interface per flow keeps SMAC/MTU/VLAN uniform. */
		if (oif_count > 1)
			return false;
	}
	if (!out_dev)
		return false;

	eg->out_dev = out_dev;
	eg->mtu = out_dev->mtu;
	ether_addr_copy(eg->smac, out_dev->dev_addr);
	if (!is_valid_ether_addr(eg->smac) || !eg->mtu || eg->mtu > 0x3fff)
		return false;

	if (netif_is_bridge_master(out_dev))
		return rtl_fe_mcast_l3_resolve_bridge(fe, out_dev, dmac, key,
						      in_port, eg);

	{
		struct net_device *real;
		struct rtl_fe_port *p;

		real = rtl_fe_mcast_l3_unwrap_vlans(out_dev, eg->vlan,
						    &eg->vlan_cnt);
		p = real ? rtl_fe_port_find(fe, real) : NULL;
		if (!rtl_fe_mcast_can_replicate(p) || p == in_port ||
		    !rtl_fe_mcast_l3_port_ready(p))
			return false;
		if (fe->itu_netdev && p->netdev == fe->itu_netdev)
			return false;
		eg->first_port = p;
		rtl_fe_mcast_l3_port_set(eg->ports, p->source);
		return true;
	}
}

static bool rtl_fe_mcast_l3_is_ipmr_parent(struct rtl_fe_mcast_l3 *l3,
					   int br_ifindex,
					   const struct rtl_mc_key *key)
{
	struct rtl_fe_mcast_l3_route *r;
	__be32 src4, dst4;

	if (!l3 || !atomic_read(&l3->route_count))
		return false;

	src4 = htonl(key->source);
	dst4 = htonl(key->group);
	list_for_each_entry(r, &l3->routes, list) {
		if (r->family != RTNL_FAMILY_IPMR)
			continue;
		if (!rtl_fe_mcast_l3_addr_match(r, RTNL_FAMILY_IPMR,
						src4, dst4, NULL, NULL))
			continue;
		if (rtl_fe_mcast_l3_in_vif_match(l3, r, br_ifindex))
			return true;
	}
	return false;
}

static bool rtl_fe_mcast_l3_resolve_l2_bridge(struct rtl_fe *fe,
					      struct net_device *brdev,
					      struct net_device *in_dev,
					      struct rtl_fe_port *in_port,
					      const u8 *src_mac,
					      const u8 *dmac,
					      const struct rtl_mc_key *key,
					      struct rtl_fe_mcast_l3_egress *eg)
{
	u8 stp_state;

	memset(eg, 0, sizeof(*eg));
	if (!brdev || !in_dev || !in_port || !key || !key->source)
		return false;
	if (!netif_is_bridge_master(brdev) || !netif_running(brdev) ||
	    br_vlan_enabled(brdev) || !br_multicast_enabled(brdev))
		return false;
	if (rtl_fe_mcast_l3_is_ipmr_parent(fe->mcast_l3, brdev->ifindex, key))
		return false;
	if (in_port->wifi_id)
		return false;
	if (netdev_master_upper_dev_get(in_dev) != brdev ||
	    !netif_running(in_dev) || !netif_carrier_ok(in_dev))
		return false;

	rcu_read_lock();
	stp_state = br_port_get_stp_state(in_dev);
	rcu_read_unlock();
	if (stp_state != BR_STATE_FORWARDING)
		return false;

	if (br_fdb_find_port(brdev, src_mac, 0) != in_dev)
		return false;
	if (rtl_fe_mcast_l3_host_joined(brdev, dmac))
		return false;

	eg->out_dev = brdev;
	return rtl_mc_resolve(fe, brdev, in_dev, in_port, key, eg, true);
}

static bool rtl_fe_mcast_l3_known(struct rtl_fe *fe,
				  const struct rtl_fe_mcast_l3_pkt *pkt)
{
	struct rtl_fe_flow *flow;

	list_for_each_entry(flow, &fe->mcast_l3_flows, mcast_l3_list) {
		struct rtl_fe_mcast_l3_meta *meta = flow->mcast_l3_meta;

		if (!meta || (flow->deleting && !flow->published))
			continue;
		if (meta->family == pkt->family &&
		    meta->proto == pkt->proto &&
		    meta->sport == pkt->sport &&
		    meta->dport == pkt->dport &&
		    meta->in_ifindex == pkt->in_ifindex &&
		    !memcmp(meta->src, pkt->src, sizeof(meta->src)) &&
		    !memcmp(meta->dst, pkt->dst, sizeof(meta->dst)))
			return true;
	}
	return false;
}

static int rtl_fe_mcast_l3_learn(struct rtl_fe_mcast_l3 *l3,
				 const struct rtl_fe_mcast_l3_pkt *pkt)
{
	struct rtl_fe *fe = l3->fe;
	struct rtl_fe_mcast_l3_route *r = NULL;
	struct rtl_fe_mcast_l3_egress eg;
	struct rtl_mc_key key;
	struct rtl_fe_mcast_l3_meta *meta;
	struct net_device *in_dev, *in_real;
	struct rtl_fe_port *in_port;
	struct rtl_fe_vlan in_vlan[2];
	struct rtl_fe_rule data = { };
	struct rtl_fe_flow *flow = NULL;
	u8 in_vlan_cnt = 0;
	u16 mcgid = RTL_FE_MCAST_NONE, hw_index = RTL_FE_MCAST_NONE;
	unsigned int active_flows = 0;
	int ret;

	if (!rtl_fe_mcast_hw_enabled() || !fe->enabled || !fe->mcast ||
	    pkt->epoch != (u32)atomic_read(&l3->epoch))
		return -EAGAIN;

	if (rtl_fe_mcast_l3_known(fe, pkt))
		return 0;

	list_for_each_entry(flow, &fe->mcast_l3_flows, mcast_l3_list)
		active_flows++;
	if (active_flows >= FE_MCAST_L3_MAX_FLOWS) {
		l3->drops++;
		return -ENOSPC;
	}

	if (!pkt->is_bridge) {
		r = rtl_fe_mcast_l3_match_route(l3, pkt);
		if (!r) {
			l3->rejects++;
			return -ENOENT;
		}
	}

	in_dev = __dev_get_by_index(&init_net, pkt->in_ifindex);
	if (!in_dev || !netif_running(in_dev) || !netif_carrier_ok(in_dev)) {
		l3->rejects++;
		return -ENOENT;
	}
	in_real = rtl_fe_mcast_l3_unwrap_vlans(in_dev, in_vlan, &in_vlan_cnt);
	in_port = in_real ? rtl_fe_port_find(fe, in_real) : NULL;
	if (!rtl_fe_mcast_l3_port_ready(in_port)) {
		l3->rejects++;
		return -EOPNOTSUPP;
	}

	key = rtl_mc_make_key(pkt->family, pkt->proto, pkt->src[3], pkt->dst[3],
			      pkt->sport, pkt->dport);
	if (pkt->is_bridge) {
		struct net_device *brdev = __dev_get_by_index(&init_net,
							      pkt->out_ifindex);

		if (!rtl_fe_mcast_l3_resolve_l2_bridge(fe, brdev, in_dev,
						       in_port, pkt->src_mac,
						       pkt->dmac, &key, &eg)) {
			l3->rejects++;
			return -EOPNOTSUPP;
		}
	} else {
		if (!rtl_fe_mcast_l3_resolve_egress(l3, r, pkt->in_ifindex,
						    in_port, pkt->dmac, &key,
						    &eg)) {
			l3->rejects++;
			return -EOPNOTSUPP;
		}
		if (eg.out_dev->ifindex != pkt->out_ifindex) {
			l3->rejects++;
			return -ENOENT;
		}
	}

	/* Ask the radios first. A sleeping receiver or a stream in backoff
	 * must not churn the hardware replication tables on every packet.
	 */
	meta = kzalloc(sizeof(*meta), GFP_KERNEL);
	if (!meta)
		return -ENOMEM;
	meta->channel = RTL_MC_CHANNELS;
	if (eg.radios) {
		ret = rtl_mc_alloc_channel(l3, &key);
		if (ret < 0)
			goto fail_meta;
		meta->channel = ret;
		meta->radios = eg.radios;
		memcpy(meta->set, eg.set, sizeof(meta->set));
		ret = rtl_mc_publish(l3, meta->channel, &eg, false);
		if (ret)
			goto fail_meta;
	}

	ret = rtl_fe_mcast_alloc(fe, &mcgid);
	if (ret)
		goto fail_meta;
	ret = rtl_fe_mcast_program_ports(fe, mcgid, eg.ports, &hw_index);
	if (ret || hw_index == RTL_FE_MCAST_NONE) {
		ret = ret ?: -EIO;
		goto fail_group;
	}

	data.kind = pkt->family == RTNL_FAMILY_IP6MR ? RTL_FE_RULE_IPV6 :
						       RTL_FE_RULE_IPV4;
	data.input = in_port;
	data.output = eg.first_port;
	data.protocol = pkt->proto;
	data.key = (struct rtl_fe_key){
		.source_port = pkt->sport,
		.destination_port = pkt->dport,
		.protocol = pkt->proto,
		.ingress = in_port->source,
		.llid = in_port->llid,
		.mask = in_port->wifi_id ? RTL_FE_MASK_WIFI_L3 : RTL_FE_MASK_L3,
	};
	memcpy(data.key.source, pkt->src, sizeof(data.key.source));
	memcpy(data.key.destination, pkt->dst, sizeof(data.key.destination));
	data.vlan_count = in_vlan_cnt;
	memcpy(data.vlan, in_vlan, sizeof(data.vlan));

	data.action = (struct rtl_fe_action){
		.bridge = pkt->is_bridge ? 1 : 0,
		.mcast = true,
		.destination = hw_index,
		.deep_queue = 0,
		.check_mask = data.key.mask,
		.vlan_set = !rtl_fe_mcast_l3_vlans_equal(in_vlan, in_vlan_cnt,
							 eg.vlan, eg.vlan_cnt),
		.vlan_count = eg.vlan_cnt,
	};
	memcpy(data.action.vlan, eg.vlan, sizeof(data.action.vlan));
	ether_addr_copy(data.source, pkt->is_bridge ? pkt->src_mac : eg.smac);
	ether_addr_copy(data.destination, pkt->dmac);
	data.mtu = pkt->is_bridge ? 0 : eg.mtu;
	data.ethernet_bytes = ETH_HLEN + VLAN_HLEN * eg.vlan_cnt;
	if (!pkt->is_bridge) {
		write_pnet(&data.in_acct.net, dev_net(in_dev));
		write_pnet(&data.out_acct.net, dev_net(eg.out_dev));
		if (in_dev != in_real) {
			data.in_acct.count = 1;
			data.in_acct.devs[0].ifindex = in_dev->ifindex;
			data.in_acct.devs[0].trim =
				ETH_HLEN + VLAN_HLEN * in_vlan_cnt;
		}
		if (eg.out_dev && eg.out_dev != eg.first_port->netdev) {
			data.out_acct.count = 1;
			data.out_acct.devs[0].ifindex = eg.out_dev->ifindex;
			data.out_acct.devs[0].trim = is_vlan_dev(eg.out_dev) ?
						     VLAN_HLEN * eg.vlan_cnt : 0;
		}
	}

	if (fe->itu_netdev && in_port->netdev == fe->itu_netdev && pkt->pon_gem) {
		ret = rtl_fe_itu_mcast_downstream(&data, pkt->pon_gem,
						  pkt->pon_generation,
						  pkt->pon_tags, pkt->pon_tag);
		if (!ret) {
			data.action.vlan_set = !rtl_fe_mcast_l3_vlans_equal(
				data.vlan, data.vlan_count,
				eg.vlan, eg.vlan_cnt);
			if (data.in_acct.count)
				data.in_acct.devs[0].trim =
					ETH_HLEN + VLAN_HLEN * data.vlan_count;
		}
	} else {
		ret = rtl_fe_itu_rule(&data);
	}
	if (ret)
		goto fail_group;

	ret = rtl_fe_install(in_port, &data, 0, &flow);
	if (!flow)
		goto fail_group;

	meta->is_bridge = pkt->is_bridge;
	meta->family = pkt->family;
	meta->proto = pkt->proto;
	meta->sport = pkt->sport;
	meta->dport = pkt->dport;
	meta->in_ifindex = pkt->in_ifindex;
	meta->out_ifindex = pkt->out_ifindex;
	memcpy(meta->src, pkt->src, sizeof(meta->src));
	memcpy(meta->dst, pkt->dst, sizeof(meta->dst));
	ether_addr_copy(meta->src_mac, pkt->src_mac);
	ether_addr_copy(meta->dmac, pkt->dmac);
	ether_addr_copy(meta->smac, eg.smac);
	meta->mtu = eg.mtu;
	memcpy(meta->ports, eg.ports, sizeof(meta->ports));
	meta->in_vlan_cnt = in_vlan_cnt;
	meta->out_vlan_cnt = eg.vlan_cnt;
	memcpy(meta->in_vlan, in_vlan, sizeof(meta->in_vlan));
	memcpy(meta->out_vlan, eg.vlan, sizeof(meta->out_vlan));
	meta->pon_gem = pkt->pon_gem;
	meta->pon_generation = pkt->pon_generation;
	meta->last_hw_hit = jiffies;

	flow->mcast = true;
	flow->mcast_l3 = true;
	flow->mcast_mcgid = mcgid;
	flow->mcast_hw_index = hw_index;
	flow->mcast_l3_meta = meta;
	if (!ret && flow->counted) {
		u32 words[RTL_FE_COUNTER_WORDS];

		if (!rtl_fe_counter_read(fe, flow->counter, words)) {
			flow->bytes = ((u64)words[1] << 32) | words[0];
			flow->packets = words[2] + words[3];
		}
	}
	list_add_tail(&flow->mcast_l3_list, &fe->mcast_l3_flows);

	if (ret) {
		/* The failed install is still published. Leave the group and
		 * channel with the retry list, without charging the MFC.
		 */
		rtl_fe_mcast_l3_revoke(fe, flow);
		l3->rejects++;
		return ret;
	}
	if (!pkt->is_bridge) {
		meta->route = r;
		meta->mfc = r->mfc;
		mr_cache_hold(meta->mfc);
		r->offload_flows++;
		r->mfc->mfc_flags |= MFC_OFFLOAD;
	}
	l3->learned++;
	return 0;

fail_group:
	rtl_fe_mcast_release_unbound(fe, mcgid);
fail_meta:
	if (meta->channel < RTL_MC_CHANNELS) {
		rtl_mc_withdraw(l3, meta->channel, meta->radios);
		__clear_bit(meta->channel, l3->channels);
	}
	kfree(meta);
	l3->rejects++;
	return ret;
}

static bool rtl_fe_mcast_l3_sync_stats(struct rtl_fe *fe,
				       struct rtl_fe_flow *flow,
				       struct rtl_fe_mcast_l3_meta *meta)
{
	u32 words[RTL_FE_COUNTER_WORDS], packets, packet_delta;
	unsigned long lu;
	unsigned int age = 0;
	u64 bytes, byte_delta, ip_bytes;
	bool hit = false;

	if (!flow->published)
		return false;

	lu = READ_ONCE(flow->lastused);
	if (time_after(lu, meta->last_hw_hit)) {
		meta->last_hw_hit = lu;
		hit = true;
	}

	if (!rtl_fe_age_read(fe, flow->hash_index, &age) && age > 1) {
		unsigned long now = jiffies;

		rtl_fe_age_write(fe, flow->hash_index, 1);
		WRITE_ONCE(flow->lastused, now);
		meta->last_hw_hit = now;
		hit = true;
	}

	if (meta->is_bridge || !meta->mfc)
		return hit;

	if (flow->counted) {
		if (rtl_fe_counter_read(fe, flow->counter, words))
			return hit;
		bytes = ((u64)words[1] << 32) | words[0];
		packets = words[2] + words[3];
		packet_delta = packets - flow->packets;
		byte_delta = bytes - flow->bytes;
		flow->packets = packets;
		flow->bytes = bytes;
		if (packet_delta) {
			u64 l2_bytes = (u64)packet_delta * flow->ethernet_bytes;

			ip_bytes = byte_delta > l2_bytes ?
				   byte_delta - l2_bytes : byte_delta;
			WRITE_ONCE(flow->lastused, jiffies);
			meta->last_hw_hit = jiffies;
			atomic_long_add(packet_delta,
					&meta->mfc->mfc_un.res.pkt);
			atomic_long_add(ip_bytes,
					&meta->mfc->mfc_un.res.bytes);
			WRITE_ONCE(meta->mfc->mfc_un.res.lastuse, jiffies);
			hit = true;
		}
	} else if (hit) {
		/* Shared EIF slot has no exclusive counter; nudge MFC pkt/lastuse
		 * once per active second so proxies polling SIOCGETSGCNT keep the
		 * route alive while offloaded.
		 */
		atomic_long_inc(&meta->mfc->mfc_un.res.pkt);
		WRITE_ONCE(meta->mfc->mfc_un.res.lastuse, jiffies);
	}
	return hit;
}

static void rtl_fe_mcast_l3_reconcile(struct rtl_fe_mcast_l3 *l3,
				      struct rtl_fe_flow *flow, bool flush)
{
	struct rtl_fe *fe = l3->fe;
	struct rtl_fe_mcast_l3_meta *meta = flow->mcast_l3_meta;
	struct rtl_fe_mcast_l3_egress eg;
	struct rtl_mc_key key;
	struct net_device *in_dev, *in_real;
	struct rtl_fe_port *in_port;
	struct rtl_fe_vlan in_vlan[2];
	bool fe_hit;
	u8 in_vlan_cnt = 0;

	/* cleanup_work owns pending deletes, including published hashes. */
	if (flow->deleting)
		return;
	if (!meta || (!meta->is_bridge && !meta->route) || flush ||
	    !rtl_fe_mcast_hw_enabled() || !fe->enabled ||
	    flow->input->retired || flow->output->retired ||
	    (meta->pon_gem &&
	     (!fe->itu_paths || meta->pon_generation != fe->itu_paths->generation))) {
		rtl_fe_delete(fe, flow);
		return;
	}

	fe_hit = rtl_fe_mcast_l3_sync_stats(fe, flow, meta);

	if (time_after(jiffies, meta->last_hw_hit + FE_MCAST_L3_IDLE_SEC * HZ)) {
		rtl_fe_delete(fe, flow);
		return;
	}

	in_dev = __dev_get_by_index(&init_net, meta->in_ifindex);
	if (!in_dev || !netif_running(in_dev) || !netif_carrier_ok(in_dev)) {
		rtl_fe_delete(fe, flow);
		return;
	}
	in_real = rtl_fe_mcast_l3_unwrap_vlans(in_dev, in_vlan, &in_vlan_cnt);
	in_port = in_real ? rtl_fe_port_find(fe, in_real) : NULL;
	if (!rtl_fe_mcast_l3_port_ready(in_port) || in_port != flow->input ||
	    !rtl_fe_mcast_l3_vlans_equal(in_vlan, in_vlan_cnt,
					 meta->in_vlan, meta->in_vlan_cnt)) {
		rtl_fe_delete(fe, flow);
		return;
	}

	key = rtl_mc_make_key(meta->family, meta->proto, meta->src[3], meta->dst[3],
			      meta->sport, meta->dport);
	if (meta->is_bridge) {
		struct net_device *brdev = __dev_get_by_index(&init_net,
							      meta->out_ifindex);

		if (!rtl_fe_mcast_l3_resolve_l2_bridge(fe, brdev, in_dev,
						       in_port, meta->src_mac,
						       meta->dmac, &key, &eg)) {
			rtl_fe_delete(fe, flow);
			return;
		}
		if (fe_hit)
			br_fdb_refresh_offload(in_dev, meta->src_mac, 0, true);
	} else {
		if (!rtl_fe_mcast_l3_resolve_egress(l3, meta->route,
						    meta->in_ifindex,
						    in_port, meta->dmac,
						    &key, &eg)) {
			rtl_fe_delete(fe, flow);
			return;
		}
	}

	/* Do not update a live mixed group in place. Detach the old hash
	 * before changing recipients, then let a software packet relearn it.
	 */
	if (meta->radios != eg.radios ||
	    (eg.radios && (memcmp(meta->set, eg.set, sizeof(meta->set)) ||
			   memcmp(meta->ports, eg.ports, sizeof(meta->ports)) ||
			   rtl_mc_publish(l3, meta->channel, &eg, fe_hit))) ||
	    eg.out_dev->ifindex != meta->out_ifindex ||
	    (!meta->is_bridge &&
	     (!ether_addr_equal(eg.smac, meta->smac) || eg.mtu != meta->mtu)) ||
	    !rtl_fe_mcast_l3_vlans_equal(eg.vlan, eg.vlan_cnt,
					 meta->out_vlan, meta->out_vlan_cnt)) {
		rtl_fe_delete(fe, flow);
		return;
	}

	if (memcmp(eg.ports, meta->ports, sizeof(eg.ports))) {
		u16 new_hw = RTL_FE_MCAST_NONE;

		if (rtl_fe_mcast_program_ports(fe, flow->mcast_mcgid,
					       eg.ports, &new_hw) ||
		    new_hw != flow->mcast_hw_index) {
			rtl_fe_delete(fe, flow);
			return;
		}
		memcpy(meta->ports, eg.ports, sizeof(meta->ports));
		l3->updates++;
	}
}

static void rtl_fe_mcast_l3_work(struct work_struct *work)
{
	struct rtl_fe_mcast_l3 *l3 = container_of(to_delayed_work(work),
						  struct rtl_fe_mcast_l3, work);
	struct rtl_fe *fe = l3->fe;
	bool flush = atomic_xchg(&l3->flush, 0);
	unsigned int budget = FE_MCAST_L3_PENDING;
	struct rtl_fe_flow *flow, *next;
	struct rtl_fe_mcast_l3_route *r;
	LIST_HEAD(local_ev);
	struct rtl_fe_mcast_l3_ev *ev, *ev_next;
	bool active = false, wfo;

	spin_lock_bh(&l3->ev_lock);
	list_splice_init(&l3->events, &local_ev);
	spin_unlock_bh(&l3->ev_lock);

	rtnl_lock();
	mutex_lock(&fe->lock);

	list_for_each_entry_safe(ev, ev_next, &local_ev, list) {
		list_del(&ev->list);
		rtl_fe_mcast_l3_process_event(l3, ev);
	}

	list_for_each_entry_safe(flow, next, &fe->mcast_l3_flows,
				 mcast_l3_list) {
		rtl_fe_mcast_l3_reconcile(l3, flow, flush);
	}
	list_for_each_entry(r, &l3->routes, list) {
		if (!r->offload_flows &&
		    (r->mfc->mfc_flags & MFC_OFFLOAD))
			r->mfc->mfc_flags &= ~MFC_OFFLOAD;
	}

	while (budget--) {
		struct rtl_fe_mcast_l3_pkt pkt;

		spin_lock_bh(&l3->pkt_lock);
		if (l3->read == l3->write) {
			spin_unlock_bh(&l3->pkt_lock);
			break;
		}
		pkt = l3->pending[l3->read];
		l3->read = (l3->read + 1) % FE_MCAST_L3_PENDING;
		spin_unlock_bh(&l3->pkt_lock);

		rtl_fe_mcast_l3_learn(l3, &pkt);
	}

	list_for_each_entry(flow, &fe->mcast_l3_flows, mcast_l3_list) {
		if (flow->published && !flow->deleting) {
			active = true;
			break;
		}
	}

	wfo = !bitmap_empty(l3->channels, RTL_MC_CHANNELS);
	mutex_unlock(&fe->lock);
	rtnl_unlock();

	if (active && !READ_ONCE(l3->stopping))
		queue_delayed_work(system_wq, &l3->work,
				   wfo ? msecs_to_jiffies(100) : HZ);
}

static void rtl_fe_mcast_l3_enqueue_pkt(struct rtl_fe_mcast_l3 *l3,
					const struct rtl_fe_mcast_l3_pkt *pkt)
{
	unsigned int next, prev;

	spin_lock_bh(&l3->pkt_lock);
	if (l3->read != l3->write) {
		prev = (l3->write + FE_MCAST_L3_PENDING - 1) %
		       FE_MCAST_L3_PENDING;
		if (!memcmp(&l3->pending[prev], pkt, sizeof(*pkt))) {
			spin_unlock_bh(&l3->pkt_lock);
			return;
		}
	}
	next = (l3->write + 1) % FE_MCAST_L3_PENDING;
	if (next != l3->read) {
		l3->pending[l3->write] = *pkt;
		l3->write = next;
	}
	spin_unlock_bh(&l3->pkt_lock);
	mod_delayed_work(system_wq, &l3->work, 0);
}

bool rtl_fe_mcast_l3_bridge_candidate(struct rtl_fe *fe, int bridge_ifindex,
				      int in_ifindex, const u8 *src_mac,
				      const u8 *dmac,
				      const struct rtl_mc_key *key,
				      u32 pon_gem, u64 pon_generation,
				      u8 pon_tags,
				      const struct rtl9617c_bridge_tag *pon_tag)
{
	struct rtl_fe_mcast_l3 *l3;
	struct rtl_fe_mcast_l3_pkt pkt = { };

	if (!fe || !rtl_fe_mcast_hw_enabled() || !rtl_fe_is_enabled(fe) ||
	    !rtl_fe_has_bindings(fe) || !src_mac || !dmac || !key)
		return false;
	l3 = READ_ONCE(fe->mcast_l3);
	if (IS_ERR_OR_NULL(l3) || READ_ONCE(l3->stopping))
		return false;
	if (!key->source || key->source >= 0xe0000000U ||
	    key->group < 0xe0000100U || key->group >= 0xf0000000U ||
	    !key->dport)
		return false;
	if (pon_gem && (pon_tags > 2 || !pon_tag))
		return false;

	pkt.is_bridge = true;
	pkt.family = RTNL_FAMILY_IPMR;
	pkt.proto = IPPROTO_UDP;
	pkt.sport = key->sport;
	pkt.dport = key->dport;
	pkt.in_ifindex = in_ifindex;
	pkt.out_ifindex = bridge_ifindex;
	pkt.src[3] = key->source;
	pkt.dst[3] = key->group;
	pkt.epoch = atomic_read(&l3->epoch);
	ether_addr_copy(pkt.src_mac, src_mac);
	ether_addr_copy(pkt.dmac, dmac);
	if (pon_gem) {
		pkt.pon_gem = pon_gem;
		pkt.pon_generation = pon_generation;
		pkt.pon_tags = pon_tags;
		memcpy(pkt.pon_tag, pon_tag, sizeof(pkt.pon_tag));
	}

	rtl_fe_mcast_l3_enqueue_pkt(l3, &pkt);
	return true;
}

static bool rtl_fe_mcast_l3_extract_ports(struct sk_buff *skb,
					  unsigned int l4_off, u8 proto,
					  u16 *sport, u16 *dport)
{
	__be16 ports[2];
	const __be16 *p;

	if (proto != IPPROTO_UDP && proto != IPPROTO_TCP)
		return false;
	p = skb_header_pointer(skb, l4_off, sizeof(ports), ports);
	if (!p)
		return false;
	*sport = ntohs(p[0]);
	*dport = ntohs(p[1]);
	return true;
}

static unsigned int rtl_fe_mcast_l3_hook_v4(void *priv, struct sk_buff *skb,
					    const struct nf_hook_state *state)
{
#ifdef CONFIG_IP_MROUTE
	struct rtl_fe_mcast_l3 *l3 = priv;
	struct rtl_fe_mcast_l3_pkt pkt = { };
	const struct rtl9617c_bridge_frame *ext;
	const struct iphdr *iph;

	if (!rtl_fe_mcast_hw_enabled() || !rtl_fe_is_enabled(l3->fe) ||
	    !rtl_fe_has_bindings(l3->fe) || !atomic_read(&l3->route_count))
		return NF_ACCEPT;
	if (!state->in || !state->out || skb_is_gso(skb) ||
	    skb_vlan_tag_present(skb) || !(IPCB(skb)->flags & IPSKB_FORWARDED))
		return NF_ACCEPT;
	if (!pskb_may_pull(skb, sizeof(*iph)))
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	if (iph->ihl != 5 || ip_is_fragment(iph) || iph->ttl < 1 ||
	    !ipv4_is_multicast(iph->daddr) ||
	    ipv4_is_local_multicast(iph->daddr))
		return NF_ACCEPT;

	if (!rtl_fe_mcast_l3_extract_ports(skb, iph->ihl * 4, iph->protocol,
					   &pkt.sport, &pkt.dport))
		return NF_ACCEPT;

	pkt.family = RTNL_FAMILY_IPMR;
	pkt.proto = iph->protocol;
	pkt.in_ifindex = state->in->ifindex;
	pkt.out_ifindex = state->out->ifindex;
	pkt.src[3] = ntohl(iph->saddr);
	pkt.dst[3] = ntohl(iph->daddr);
	pkt.epoch = atomic_read(&l3->epoch);
	ip_eth_mc_map(iph->daddr, pkt.dmac);

	ext = skb_ext_find(skb, SKB_EXT_RTL9617C_BRIDGE);
	if (ext && ext->pon_gem) {
		if (ext->tags > 2)
			return NF_ACCEPT;
		pkt.pon_gem = ext->pon_gem;
		pkt.pon_generation = ext->pon_generation;
		pkt.pon_tags = ext->tags;
		memcpy(pkt.pon_tag, ext->tag, sizeof(pkt.pon_tag));
	}

	rtl_fe_mcast_l3_enqueue_pkt(l3, &pkt);
#endif
	return NF_ACCEPT;
}

static unsigned int rtl_fe_mcast_l3_hook_v6(void *priv, struct sk_buff *skb,
					    const struct nf_hook_state *state)
{
#ifdef CONFIG_IPV6_MROUTE
	struct rtl_fe_mcast_l3 *l3 = priv;
	struct rtl_fe_mcast_l3_pkt pkt = { };
	const struct rtl9617c_bridge_frame *ext;
	const struct ipv6hdr *ip6h;
	unsigned int i;

	if (!rtl_fe_mcast_hw_enabled() || !rtl_fe_is_enabled(l3->fe) ||
	    !rtl_fe_has_bindings(l3->fe) || !atomic_read(&l3->route_count))
		return NF_ACCEPT;
	if (!state->in || !state->out || skb_is_gso(skb) ||
	    skb_vlan_tag_present(skb) ||
	    !(IP6CB(skb)->flags & IP6SKB_FORWARDED))
		return NF_ACCEPT;
	if (!pskb_may_pull(skb, sizeof(*ip6h)))
		return NF_ACCEPT;

	ip6h = ipv6_hdr(skb);
	if (ip6h->hop_limit < 1 || !ipv6_addr_is_multicast(&ip6h->daddr) ||
	    ipv6_addr_scope(&ip6h->daddr) <= IPV6_ADDR_SCOPE_LINKLOCAL)
		return NF_ACCEPT;

	if (!rtl_fe_mcast_l3_extract_ports(skb, sizeof(*ip6h), ip6h->nexthdr,
					   &pkt.sport, &pkt.dport))
		return NF_ACCEPT;

	pkt.family = RTNL_FAMILY_IP6MR;
	pkt.proto = ip6h->nexthdr;
	pkt.in_ifindex = state->in->ifindex;
	pkt.out_ifindex = state->out->ifindex;
	for (i = 0; i < 4; i++) {
		pkt.src[i] = ntohl(ip6h->saddr.s6_addr32[i]);
		pkt.dst[i] = ntohl(ip6h->daddr.s6_addr32[i]);
	}
	pkt.epoch = atomic_read(&l3->epoch);
	ipv6_eth_mc_map(&ip6h->daddr, pkt.dmac);

	ext = skb_ext_find(skb, SKB_EXT_RTL9617C_BRIDGE);
	if (ext && ext->pon_gem) {
		if (ext->tags > 2)
			return NF_ACCEPT;
		pkt.pon_gem = ext->pon_gem;
		pkt.pon_generation = ext->pon_generation;
		pkt.pon_tags = ext->tags;
		memcpy(pkt.pon_tag, ext->tag, sizeof(pkt.pon_tag));
	}

	rtl_fe_mcast_l3_enqueue_pkt(l3, &pkt);
#endif
	return NF_ACCEPT;
}

static int rtl_fe_mcast_l3_fib_event(struct notifier_block *nb,
				     unsigned long event, void *ptr)
{
	struct rtl_fe_mcast_l3 *l3 = container_of(nb, struct rtl_fe_mcast_l3,
						  fib_nb);
	struct fib_notifier_info *info = ptr;
	struct rtl_fe_mcast_l3_ev *ev;

	if (READ_ONCE(l3->stopping))
		return NOTIFY_DONE;
	if (info->family != RTNL_FAMILY_IPMR &&
	    info->family != RTNL_FAMILY_IP6MR)
		return NOTIFY_DONE;

	switch (event) {
	case FIB_EVENT_VIF_ADD:
	case FIB_EVENT_VIF_DEL:
	case FIB_EVENT_ENTRY_ADD:
	case FIB_EVENT_ENTRY_REPLACE:
	case FIB_EVENT_ENTRY_DEL:
		break;
	default:
		return NOTIFY_DONE;
	}

	ev = kzalloc(sizeof(*ev), GFP_ATOMIC);
	if (!ev)
		return NOTIFY_DONE;

	ev->event = event;
	ev->family = info->family;
	if (event == FIB_EVENT_VIF_ADD || event == FIB_EVENT_VIF_DEL) {
		struct vif_entry_notifier_info *ven = ptr;

		ev->tb_id = ven->tb_id;
		ev->vif_index = ven->vif_index;
		ev->vif_flags = ven->vif_flags;
		ev->ifindex = ven->dev ? ven->dev->ifindex : 0;
	} else {
		struct mfc_entry_notifier_info *men = ptr;

		if (!men->mfc) {
			kfree(ev);
			return NOTIFY_DONE;
		}
		ev->tb_id = men->tb_id;
		ev->mfc = men->mfc;
		mr_cache_hold(ev->mfc);
		if (event == FIB_EVENT_ENTRY_ADD ||
		    event == FIB_EVENT_ENTRY_REPLACE) {
			rcu_read_lock();
			ev->valid = rtl_fe_mcast_l3_snapshot_mfc(ev,
								info->family,
								ev->mfc);
			rcu_read_unlock();
		}
	}

	spin_lock_bh(&l3->ev_lock);
	list_add_tail(&ev->list, &l3->events);
	spin_unlock_bh(&l3->ev_lock);
	mod_delayed_work(system_wq, &l3->work, 0);
	return NOTIFY_DONE;
}

static void rtl_fe_mcast_l3_invalidate_l3(struct rtl_fe_mcast_l3 *l3,
					  bool flush)
{
	if (!l3 || READ_ONCE(l3->stopping))
		return;
	atomic_inc(&l3->epoch);
	if (flush)
		atomic_set(&l3->flush, 1);
	mod_delayed_work(system_wq, &l3->work, 0);
}

static void rtl_fe_mcast_l3_fib_aborted(struct notifier_block *nb)
{
	struct rtl_fe_mcast_l3 *l3 = container_of(nb, struct rtl_fe_mcast_l3,
						  fib_nb);

	rtl_fe_mcast_l3_invalidate_l3(l3, true);
}

static int rtl_fe_mcast_l3_netdev_event(struct notifier_block *nb,
					unsigned long event, void *ptr)
{
	struct rtl_fe_mcast_l3 *l3 = container_of(nb, struct rtl_fe_mcast_l3,
						  netdev_nb);

	switch (event) {
	case NETDEV_DOWN:
	case NETDEV_UP:
	case NETDEV_CHANGE:
	case NETDEV_CHANGEUPPER:
	case NETDEV_PRECHANGEUPPER:
	case NETDEV_CHANGEINFODATA:
	case NETDEV_CHANGEADDR:
	case NETDEV_CHANGEMTU:
	case NETDEV_UNREGISTER:
		rtl_fe_mcast_l3_invalidate_l3(l3,
					      event == NETDEV_UNREGISTER);
		break;
	}
	return NOTIFY_DONE;
}

void rtl_fe_mcast_l3_invalidate(struct rtl_fe *fe, bool flush)
{
	if (!fe || !fe->mcast_l3)
		return;
	rtl_fe_mcast_l3_invalidate_l3(fe->mcast_l3, flush);
}

/* A delayed hardware delete must not keep either radio transmitting.
 * Retain the slot and tuple until cleanup completes. Clear the mask so
 * retries never call a replacement provider for the old reservation.
 */
void rtl_fe_mcast_l3_revoke(struct rtl_fe *fe, struct rtl_fe_flow *flow)
{
	struct rtl_fe_mcast_l3_meta *meta = flow->mcast_l3_meta;

	if (!meta || !meta->radios || !fe->mcast_l3)
		return;
	rtl_mc_withdraw(fe->mcast_l3, meta->channel, meta->radios);
	meta->radios = 0;
}

/* Called under fe->lock from rtl_fe_delete(). */
void rtl_fe_mcast_l3_flow_removed(struct rtl_fe *fe, struct rtl_fe_flow *flow)
{
	struct rtl_fe_mcast_l3_meta *meta = flow->mcast_l3_meta;

	if (meta && meta->channel < RTL_MC_CHANNELS && fe->mcast_l3) {
		rtl_fe_mcast_l3_revoke(fe, flow);
		__clear_bit(meta->channel, fe->mcast_l3->channels);
	}
	flow->mcast_l3_meta = NULL;
	flow->mcast_l3 = false;
	list_del_init(&flow->mcast_l3_list);

	if (!meta)
		return;

	if (meta->route && meta->route->offload_flows) {
		if (--meta->route->offload_flows == 0 &&
		    fe->mcast_l3 &&
		    !READ_ONCE(fe->mcast_l3->stopping))
			mod_delayed_work(system_wq, &fe->mcast_l3->work, 0);
	}
	if (meta->mfc)
		mr_cache_put(meta->mfc);
	kfree(meta);
}

static int rtl_fe_mcast_l3_show(struct seq_file *s, void *unused)
{
	struct rtl_fe *fe = s->private;
	struct rtl_fe_mcast_l3 *l3 = fe->mcast_l3;
	struct rtl_fe_mcast_l3_vif *vif;
	struct rtl_fe_mcast_l3_route *r;
	struct rtl_fe_flow *flow;
	unsigned int i;

	if (!l3)
		return -ENODEV;

	rtnl_lock();
	mutex_lock(&fe->lock);
	seq_printf(s, "enabled=%u mcast_hw=%u routes=%d learned=%llu updates=%llu rejects=%llu drops=%llu\n",
		   fe->enabled, rtl_fe_mcast_hw_enabled(),
		   atomic_read(&l3->route_count), l3->learned, l3->updates,
		   l3->rejects, l3->drops);

	list_for_each_entry(vif, &l3->vifs, list) {
		struct net_device *dev = __dev_get_by_index(&init_net,
							    vif->ifindex);

		seq_printf(s, "vif %s tb=%u idx=%u ifindex=%d dev=%s flags=0x%x\n",
			   vif->family == RTNL_FAMILY_IP6MR ? "v6" : "v4",
			   vif->tb_id, vif->vif_index, vif->ifindex,
			   dev ? dev->name : "(gone)", vif->vif_flags);
	}

	list_for_each_entry(r, &l3->routes, list) {
		if (r->family == RTNL_FAMILY_IPMR)
			seq_printf(s, "mfc v4 tb=%u src=%pI4 dst=%pI4 parent=%u offload=%u pkt=%ld bytes=%ld oifs=",
				   r->tb_id, &r->src4, &r->dst4, r->parent_vif,
				   r->offload_flows,
				   atomic_long_read(&r->mfc->mfc_un.res.pkt),
				   atomic_long_read(&r->mfc->mfc_un.res.bytes));
		else
			seq_printf(s, "mfc v6 tb=%u src=%pI6c dst=%pI6c parent=%u offload=%u pkt=%ld bytes=%ld oifs=",
				   r->tb_id, &r->src6, &r->dst6, r->parent_vif,
				   r->offload_flows,
				   atomic_long_read(&r->mfc->mfc_un.res.pkt),
				   atomic_long_read(&r->mfc->mfc_un.res.bytes));
		for (i = r->minvif; i < r->maxvif && i < MAXVIFS; i++) {
			if (r->ttls[i] < 255)
				seq_printf(s, "%u(ttl=%u) ", i, r->ttls[i]);
		}
		seq_putc(s, '\n');
	}

	list_for_each_entry(flow, &fe->mcast_l3_flows, mcast_l3_list) {
		struct rtl_fe_mcast_l3_meta *meta = flow->mcast_l3_meta;
		struct net_device *indev, *outdev;

		if (!meta || flow->deleting)
			continue;
		indev = __dev_get_by_index(&init_net, meta->in_ifindex);
		outdev = __dev_get_by_index(&init_net, meta->out_ifindex);
		if (meta->family == RTNL_FAMILY_IPMR) {
			__be32 s4 = htonl(meta->src[3]);
			__be32 d4 = htonl(meta->dst[3]);

			seq_printf(s, "flow v4 %pI4:%u -> %pI4:%u proto=%u",
				   &s4, meta->sport, &d4, meta->dport,
				   meta->proto);
		} else {
			struct in6_addr s6, d6;

			for (i = 0; i < 4; i++) {
				s6.s6_addr32[i] = htonl(meta->src[i]);
				d6.s6_addr32[i] = htonl(meta->dst[i]);
			}
			seq_printf(s, "flow v6 [%pI6c]:%u -> [%pI6c]:%u proto=%u",
				   &s6, meta->sport, &d6, meta->dport,
				   meta->proto);
		}
		if (meta->is_bridge)
			seq_puts(s, " bridge=1");
		if (meta->radios)
			seq_printf(s, " channel=%u wfo_mask=%u sta0=%u sta1=%u",
				   meta->channel, meta->radios,
				   meta->set[0].count, meta->set[1].count);
		seq_printf(s, " in=%s out=%s smac=%pM hash=%u counter=%u(%u) mcgid=%u mce=%u pkts=%u bytes=%llu ports=",
			   indev ? indev->name : "(gone)",
			   outdev ? outdev->name : "(gone)",
			   meta->is_bridge ? meta->src_mac : meta->smac,
			   flow->hash_index, flow->counter,
			   flow->hw_counted, flow->mcast_mcgid,
			   flow->mcast_hw_index, flow->packets, flow->bytes);
		for (i = 0; i < RTL_FE_MCAST_MASK_BYTES; i++)
			seq_printf(s, "%02x", meta->ports[i]);
		seq_putc(s, '\n');
	}

	mutex_unlock(&fe->lock);
	rtnl_unlock();
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(rtl_fe_mcast_l3);

void rtl_fe_mcast_l3_debugfs_init(struct rtl_fe *fe)
{
	if (!fe || !fe->mcast_l3 || !fe->debugfs)
		return;
	debugfs_create_file("mcast_l3", 0400, fe->debugfs, fe,
			    &rtl_fe_mcast_l3_fops);
}

static void rtl_fe_mcast_l3_free_pending(struct rtl_fe_mcast_l3 *l3)
{
	struct rtl_fe_mcast_l3_ev *ev, *enext;
	struct rtl_fe_mcast_l3_route *r, *rnext;
	struct rtl_fe_mcast_l3_vif *vif, *vnext;
	LIST_HEAD(local_ev);

	spin_lock_bh(&l3->ev_lock);
	list_splice_init(&l3->events, &local_ev);
	spin_unlock_bh(&l3->ev_lock);
	list_for_each_entry_safe(ev, enext, &local_ev, list) {
		list_del(&ev->list);
		if (ev->mfc)
			mr_cache_put(ev->mfc);
		kfree(ev);
	}
	list_for_each_entry_safe(r, rnext, &l3->routes, list) {
		list_del(&r->list);
		if (r->mfc)
			r->mfc->mfc_flags &= ~MFC_OFFLOAD;
		mr_cache_put(r->mfc);
		kfree(r);
	}
	list_for_each_entry_safe(vif, vnext, &l3->vifs, list) {
		list_del(&vif->list);
		kfree(vif);
	}
}

struct rtl_fe_mcast_l3 *rtl_fe_mcast_l3_start(struct rtl_fe *fe)
{
	struct rtl_fe_mcast_l3 *l3;
	int ret;

	l3 = kzalloc(sizeof(*l3), GFP_KERNEL);
	if (!l3)
		return ERR_PTR(-ENOMEM);

	l3->fe = fe;
	INIT_DELAYED_WORK(&l3->work, rtl_fe_mcast_l3_work);
	spin_lock_init(&l3->ev_lock);
	INIT_LIST_HEAD(&l3->events);
	spin_lock_init(&l3->pkt_lock);
	INIT_LIST_HEAD(&l3->vifs);
	INIT_LIST_HEAD(&l3->routes);

	l3->hooks[0] = (struct nf_hook_ops){
		.hook = rtl_fe_mcast_l3_hook_v4,
		.priv = l3,
		.pf = NFPROTO_IPV4,
		.hooknum = NF_INET_FORWARD,
		.priority = INT_MAX,
	};
	l3->hooks[1] = (struct nf_hook_ops){
		.hook = rtl_fe_mcast_l3_hook_v6,
		.priv = l3,
		.pf = NFPROTO_IPV6,
		.hooknum = NF_INET_FORWARD,
		.priority = INT_MAX,
	};
	ret = nf_register_net_hooks(&init_net, l3->hooks,
				    ARRAY_SIZE(l3->hooks));
	if (ret)
		goto err_free;

	l3->netdev_nb.notifier_call = rtl_fe_mcast_l3_netdev_event;
	ret = register_netdevice_notifier(&l3->netdev_nb);
	if (ret)
		goto err_nf;

	l3->fib_nb.notifier_call = rtl_fe_mcast_l3_fib_event;
	ret = register_fib_notifier(&init_net, &l3->fib_nb,
				    rtl_fe_mcast_l3_fib_aborted, NULL);
	if (ret)
		goto err_netdev;

	return l3;

err_netdev:
	unregister_netdevice_notifier(&l3->netdev_nb);
err_nf:
	nf_unregister_net_hooks(&init_net, l3->hooks, ARRAY_SIZE(l3->hooks));
err_free:
	WRITE_ONCE(l3->stopping, true);
	cancel_delayed_work_sync(&l3->work);
	rtnl_lock();
	rtl_fe_mcast_l3_free_pending(l3);
	rtnl_unlock();
	kfree(l3);
	return ERR_PTR(ret);
}

void rtl_fe_mcast_l3_stop(struct rtl_fe_mcast_l3 *l3)
{
	struct rtl_fe *fe;
	struct rtl_fe_flow *flow, *fnext;
	struct rtl_fe_mcast_l3_ev *ev, *enext;
	struct rtl_fe_mcast_l3_route *r, *rnext;
	struct rtl_fe_mcast_l3_vif *vif, *vnext;

	if (!l3)
		return;
	fe = l3->fe;

	WRITE_ONCE(l3->stopping, true);
	nf_unregister_net_hooks(&init_net, l3->hooks, ARRAY_SIZE(l3->hooks));
	unregister_netdevice_notifier(&l3->netdev_nb);
	unregister_fib_notifier(&init_net, &l3->fib_nb);
	cancel_delayed_work_sync(&l3->work);

	rtnl_lock();
	mutex_lock(&fe->lock);
	list_for_each_entry_safe(flow, fnext, &fe->mcast_l3_flows,
				 mcast_l3_list) {
		struct rtl_fe_mcast_l3_meta *meta = flow->mcast_l3_meta;

		if (meta)
			meta->route = NULL;
		if (rtl_fe_delete(fe, flow)) {
			/* cleanup_work retains the hash and MCGID. No retry
			 * after L3 shutdown needs a route or a radio callback.
			 */
			rtl_fe_mcast_l3_flow_removed(fe, flow);
		}
	}
	list_for_each_entry_safe(ev, enext, &l3->events, list) {
		list_del(&ev->list);
		if (ev->mfc)
			mr_cache_put(ev->mfc);
		kfree(ev);
	}
	list_for_each_entry_safe(r, rnext, &l3->routes, list) {
		list_del(&r->list);
		r->mfc->mfc_flags &= ~MFC_OFFLOAD;
		mr_cache_put(r->mfc);
		kfree(r);
	}
	list_for_each_entry_safe(vif, vnext, &l3->vifs, list) {
		list_del(&vif->list);
		kfree(vif);
	}
	fe->mcast_l3 = NULL;
	mutex_unlock(&fe->lock);
	rtnl_unlock();

	kfree(l3);
}
