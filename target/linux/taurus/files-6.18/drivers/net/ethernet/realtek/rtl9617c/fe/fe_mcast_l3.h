/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RTL9617C_FE_MCAST_L3_H
#define RTL9617C_FE_MCAST_L3_H

#include <linux/rtl9617c-mcast.h>

struct rtl_fe;
struct rtl_fe_flow;
struct rtl_fe_mcast_l3;
struct rtl9617c_bridge_tag;

int rtl_fe_mcast_l3_radio(struct rtl_fe *fe, unsigned int slot,
			  rtl_mc_update_t update, void *ctx);
struct rtl_fe_mcast_l3 *rtl_fe_mcast_l3_start(struct rtl_fe *fe);
void rtl_fe_mcast_l3_stop(struct rtl_fe_mcast_l3 *l3);
bool rtl_fe_mcast_l3_bridge_candidate(struct rtl_fe *fe, int bridge_ifindex,
				      int in_ifindex, const u8 *src_mac,
				      const u8 *dmac,
				      const struct rtl_mc_key *key,
				      u32 pon_gem, u64 pon_generation,
				      u8 pon_tags,
				      const struct rtl9617c_bridge_tag *pon_tag);
void rtl_fe_mcast_l3_invalidate(struct rtl_fe *fe, bool flush);
void rtl_fe_mcast_l3_revoke(struct rtl_fe *fe, struct rtl_fe_flow *flow);
void rtl_fe_mcast_l3_flow_removed(struct rtl_fe *fe, struct rtl_fe_flow *flow);
void rtl_fe_mcast_l3_debugfs_init(struct rtl_fe *fe);

#endif /* RTL9617C_FE_MCAST_L3_H */
