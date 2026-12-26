/* SPDX-License-Identifier: GPL-2.0-only */
/* Included directly into net/bridge/br_multicast.c after br_private.h via
 * 671-bridge-rtl9617c-multicast-snapshot.patch (requires CONFIG_BRIDGE=y
 * because rtl9617c_fe invokes br_rtl9617c_mc_members() directly).
 * Return only ifindices and MACs. The caller holds RTNL until it has
 * finished resolving the returned devices.
 */
#if IS_ENABLED(CONFIG_BRIDGE_IGMP_SNOOPING)
#include <linux/etherdevice.h>
#include <linux/in.h>
#include <linux/rtl9617c-mcast.h>

int br_rtl9617c_mc_members(struct net_device *dev, const struct rtl_mc_key *key,
			   struct rtl_mc_member *out)
{
	struct net_bridge_mdb_entry *star, *mp = NULL;
	struct net_bridge_port_group *pg;
	struct ethhdr eth = { .h_proto = htons(ETH_P_IP) };
	struct net_bridge *br;
	struct br_ip ip;
	int n = 0;

	ASSERT_RTNL();
	if (!netif_is_bridge_master(dev))
		return -EINVAL;
	br = netdev_priv(dev);
	memset(&ip, 0, sizeof(ip));
	ip.proto = htons(ETH_P_IP);
	ip.dst.ip4 = htonl(key->group);

	spin_lock_bh(&br->multicast_lock);
	if (!br_opt_get(br, BROPT_MULTICAST_ENABLED) || br_vlan_enabled(dev) ||
	    !br_multicast_querier_exists(&br->multicast_ctx, &eth, NULL))
		goto unsupported;
	/* Mirror br_mdb_entry_skb_get() for VID 0. A router port may
	 * require a separate copy not described by the listener list.
	 */
	if (!hlist_empty(&br->multicast_ctx.ip4_mc_router_list))
		goto unsupported;
	star = br_mdb_ip_get(br, &ip);
	if (star && star->host_joined)
		goto unsupported;
	if (br->multicast_ctx.multicast_igmp_version == 3) {
		ip.src.ip4 = htonl(key->source);
		mp = br_mdb_ip_get(br, &ip);
	}
	if (!mp)
		mp = star;
	if (!mp || mp->host_joined)
		goto unsupported;

	/* The (S,G) table is keyed by port and source, so two hosts on
	 * the same port can collapse into one record. Require an unambiguous
	 * per-port subscription before using a source-specific entry.
	 */
	if (star && mp != star) {
		struct net_bridge_port_group *other;
		int seen = 0;

		for (pg = mlock_dereference(star->ports, br); pg;
		     pg = mlock_dereference(pg->next, br)) {
			if (++seen > RTL_MC_MEMBERS)
				goto unsupported;
			if (!(pg->key.port->flags & BR_MULTICAST_TO_UNICAST))
				continue;
			for (other = mlock_dereference(star->ports, br); other != pg;
			     other = mlock_dereference(other->next, br))
				if (other->key.port == pg->key.port)
					goto unsupported;
		}
	}

	for (pg = mlock_dereference(mp->ports, br); pg;
	     pg = mlock_dereference(pg->next, br)) {
		struct net_bridge_port *p = pg->key.port;

		if (n == RTL_MC_MEMBERS || p->state != BR_STATE_FORWARDING ||
		    (pg->flags & MDB_PG_FLAGS_BLOCKED))
			goto unsupported;
		if (mp == star && (pg->filter_mode != MCAST_EXCLUDE ||
				   !hlist_empty(&pg->src_list)))
			goto unsupported;
		out[n].ifindex = p->dev->ifindex;
		if (p->flags & BR_MULTICAST_TO_UNICAST) {
			/* Synthesized *,G exclusions can carry another port's
			 * eth_addr. Never infer a station from those records.
			 */
			if ((pg->flags & MDB_PG_FLAGS_STAR_EXCL) ||
			    !is_valid_ether_addr(pg->eth_addr))
				goto unsupported;
			ether_addr_copy(out[n].addr, pg->eth_addr);
		} else {
			eth_zero_addr(out[n].addr);
		}
		n++;
	}
	spin_unlock_bh(&br->multicast_lock);
	return n;
unsupported:
	spin_unlock_bh(&br->multicast_lock);
	return -EOPNOTSUPP;
}
EXPORT_SYMBOL_GPL(br_rtl9617c_mc_members);
#endif
