/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RTL9617C_MCAST_H
#define RTL9617C_MCAST_H

#include <linux/netdevice.h>

#define RTL_MC_STATIONS 4
#define RTL_MC_RADIOS 2
#define RTL_MC_MEMBERS 16
#define RTL_MC_CHANNELS 32

/* Only routed IPv4 UDP is eligible. All fields are host order. The
 * untagged PE frame has no ingress/bridge ID, so the tuple is unique
 * across active offloads even if two bridges use the same addresses.
 */
struct rtl_mc_key {
	u32 source, group;
	u16 sport, dport;
};

struct rtl_mc_member {
	int ifindex;
	u8 addr[ETH_ALEN] __aligned(2);
};

struct rtl_mc_radio_set {
	int bridge;
	struct rtl_mc_key key;
	unsigned int count;
	struct rtl_mc_member sta[RTL_MC_STATIONS];
};

/* fe->lock serializes updates. NULL withdraws only this channel. The
 * owner reserves the same index on both radios until hardware teardown.
 */
typedef int (*rtl_mc_update_t)(void *ctx, unsigned int channel,
			       const struct rtl_mc_radio_set *set, bool fe_hit);

#if IS_ENABLED(CONFIG_RTL9617C_FE)
int rtl9617c_ni_mc_register_channels(struct device *dev, unsigned int slot,
				     rtl_mc_update_t update, void *ctx);
void rtl9617c_ni_mc_unregister_channels(struct device *dev, unsigned int slot,
					void *ctx);
#else
static inline int rtl9617c_ni_mc_register_channels(struct device *dev,
						   unsigned int slot,
						   rtl_mc_update_t update, void *ctx)
{
	return -ENODEV;
}

static inline void rtl9617c_ni_mc_unregister_channels(struct device *dev,
						      unsigned int slot, void *ctx)
{
}
#endif

#if IS_ENABLED(CONFIG_BRIDGE_IGMP_SNOOPING)
int br_rtl9617c_mc_members(struct net_device *dev, const struct rtl_mc_key *key,
			   struct rtl_mc_member *out);
#else
static inline int br_rtl9617c_mc_members(struct net_device *dev,
					 const struct rtl_mc_key *key,
					 struct rtl_mc_member *out)
{
	return -EOPNOTSUPP;
}
#endif
#endif
