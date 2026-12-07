// SPDX-License-Identifier: GPL-2.0
#include <linux/clk-provider.h>
#include <linux/clk.h>
#include <linux/cpuhplock.h>
#include <linux/cpumask.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/mfd/syscon.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/reboot.h>
#include <linux/regmap.h>
#include <linux/slab.h>
#include <linux/stop_machine.h>
#include <asm/barrier.h>

#define TAURUS_REG_BLOCK_RESET		0x098
#define TAURUS_REG_GLOBAL_CONFIG	0x0c0
#define TAURUS_REG_STRAP		0x0ac
#define TAURUS_REG_CPLLDIV		0x200
#define TAURUS_REG_CPLLMUX		0x204
#define TAURUS_REG_EPLLDIV		0x208
#define TAURUS_REG_EPLLDIV2		0x20c
#define TAURUS_REG_PEDIV		0x210
#define TAURUS_REG_CPLL0		0x230
#define TAURUS_REG_EPLL0		0x238
#define TAURUS_REG_FPLL0		0x240
#define TAURUS_REG_SYS_INT	0x15c
#define TAURUS_SYS_INT_CPLL_LOCK	0

#define TAURUS_DIVN_BASE		3
#define TAURUS_DIVN_SHIFT		0
#define TAURUS_DIVN_WIDTH		8
#define TAURUS_PREDIV_BASE		2
#define TAURUS_PREDIV_SHIFT		12
#define TAURUS_PREDIV_WIDTH		2
#define TAURUS_PREDIV_BPS_SHIFT		14
#define TAURUS_CPLL_RSTB_SHIFT		10
#define TAURUS_CPLL_RSTB_WIDTH		2

#define TAURUS_RST_RCPU0		20
#define TAURUS_RST_RCPU1		21
#define TAURUS_RST_ALL_RCPU_MASK	(BIT(TAURUS_RST_RCPU0) | BIT(TAURUS_RST_RCPU1))

#define TAURUS_CPLLDIV_CORTEX_SHIFT	0
#define TAURUS_CPLLDIV_CORTEX_WIDTH	6
#define TAURUS_CPLLDIV_OVERRIDE		6
#define TAURUS_CPLLDIV_F2C_SHIFT	7
#define TAURUS_CPLLDIV_F2C_WIDTH	4
#define TAURUS_CPLLDIV_CF_SEL		11
#define TAURUS_CPLLDIV_MODE_OVERRIDE	31

#define TAURUS_PEDIV_FPLL_DIV_MASK	0x3fU
#define TAURUS_PEDIV_FPLL_DIV_DEF	0x04U
#define TAURUS_PEDIV_OFFLOAD_SEL	6
#define TAURUS_PEDIV_FULLSPEED_SEL	22

#define TAURUS_STRAP_SPEED_SHIFT	1
#define TAURUS_STRAP_SPEED_WIDTH	3

#define TAURUS_CPLLMUX_MAGIC		0xff000000

/*
 * Taurus CPLL0 exposes no lock-status bit; allow generous settle time after
 * CPLL_RSTB release and mux transitions across PVT corners before switching
 * the Cortex-A55 cluster back from F2C onto CPLL.
 */
#define TAURUS_DELAY_PLL_FOR_LOCK	2000
#define TAURUS_DELAY_PLL_FOR_SWITCH	20
#define TAURUS_DELAY_PLL_FOR_RESET	10

static inline void taurus_clk_sync_barrier(void)
{
#ifdef CONFIG_ARM64
	dsb(sy);
	isb();
#else
	mb();
#endif
}

#define clk_mask(width)			((1U << (width)) - 1)

#define to_taurus_pll_clk(_hw)		container_of(_hw, struct taurus_pll_clk, hw)
#define to_taurus_div_clk(_hw)		container_of(_hw, struct taurus_div_clk, hw)
#define to_taurus_mux_clk(_hw)		container_of(_hw, struct taurus_mux_clk, hw)
#define to_taurus_gate_clk(_hw)		container_of(_hw, struct taurus_gate_clk, hw)
#define to_taurus_cpu_daemon(_hw)	container_of(_hw, struct taurus_cpu_daemon, hw)

#define TAURUS_DIV_FLAGS		(CLK_DIVIDER_ONE_BASED | CLK_DIVIDER_ALLOW_ZERO)

enum {
	TAURUS_CLK_PLL,
	TAURUS_CLK_DIVIDER,
	TAURUS_CLK_MUX,
	TAURUS_CLK_GATE,
	TAURUS_CLK_FIXED_FACTOR,
	TAURUS_CLK_PE_DAEMON,
	TAURUS_CLK_CPU_DAEMON,
};

enum {
	TAURUS_CPUD_REF,
	TAURUS_CPUD_CPLL,
	TAURUS_CPUD_DIV_F2C,
	TAURUS_CPUD_MUX_CPU,
	TAURUS_CPUD_DIV_CORTEX,
	TAURUS_CPUD_CLKS_NUM,
};

struct taurus_clk_reg {
	struct regmap *glb;
	void __iomem *regbase;
	spinlock_t regs_lock;
};

static u32 taurus_clk_read(struct taurus_clk_reg *regs, u32 off)
{
	u32 val = 0;

	if (regs->glb) {
		regmap_read(regs->glb, off, &val);
		return val;
	}
	return readl(regs->regbase + off);
}

static void taurus_clk_write(struct taurus_clk_reg *regs, u32 off, u32 val)
{
	if (regs->glb) {
		regmap_write(regs->glb, off, val);
		return;
	}
	writel(val, regs->regbase + off);
}

static void taurus_clk_rmw(struct taurus_clk_reg *regs, u32 off,
			   u32 mask, u32 val)
{
	unsigned long flags;
	u32 cur;

	if (regs->glb) {
		regmap_update_bits(regs->glb, off, mask, val);
		return;
	}
	spin_lock_irqsave(&regs->regs_lock, flags);
	cur = readl(regs->regbase + off);
	cur = (cur & ~mask) | (val & mask);
	writel(cur, regs->regbase + off);
	spin_unlock_irqrestore(&regs->regs_lock, flags);
}

struct taurus_clk_param {
	int type;
	u32 reg;
};

struct taurus_pll_clk {
	struct taurus_clk_reg *regs;
	u32 reg;
	struct clk_hw hw;
};

struct taurus_div_clk {
	struct taurus_clk_reg *regs;
	u32 reg;
	u8 shift;
	u8 width;
	struct clk_hw hw;
};

struct taurus_mux_clk {
	struct taurus_clk_reg *regs;
	u32 reg;
	u8 shift;
	struct clk_hw hw;
};

struct taurus_gate_clk {
	struct taurus_clk_reg *regs;
	u32 reg;
	u8 bit;
	bool active_low;
	struct clk_hw hw;
};

struct taurus_pll_param {
	unsigned int pll;
	unsigned int prediv;
	unsigned int divn;
};

struct taurus_cpu_strap_speed {
	unsigned int pll;
	unsigned int div;
};

struct taurus_pe_speed {
	unsigned int pll;
	unsigned int div;
};

struct taurus_cpu_daemon {
	struct taurus_clk_reg *regs;
	struct mutex mlock;
	struct clk_hw hw;
	struct clk *clks[TAURUS_CPUD_CLKS_NUM];
	struct notifier_block reboot_nb;
	unsigned long ref_rate;
	unsigned long strap_rate;
	bool rebooting;
};

static struct taurus_cpu_daemon *taurus_cpu_clk_dev;

static const struct taurus_pll_param taurus_pll_param_table[] = {
	{ .pll = 40, .prediv = 5, .divn = 200, },
	{ .pll = 44, .prediv = 5, .divn = 220, },
	{ .pll = 46, .prediv = 5, .divn = 230, },
	{ .pll = 48, .prediv = 5, .divn = 240, },
	{ .pll = 50, .prediv = 5, .divn = 250, },
	{ .pll = 56, .prediv = 3, .divn = 168, },
	{ .pll = 64, .prediv = 3, .divn = 192, },
	{ .pll = 72, .prediv = 3, .divn = 216, },
	{ .pll = 80, .prediv = 2, .divn = 160, },
};

static const struct taurus_cpu_strap_speed taurus_cpu_strap_speed_table[] = {
	{ .pll = 48, .div = 3, },
	{ .pll = 50, .div = 2, },
	{ .pll = 56, .div = 2, },
	{ .pll = 64, .div = 2, },
	{ .pll = 72, .div = 2, },
	{ .pll = 40, .div = 1, },
	{ .pll = 44, .div = 1, },
	{ .pll = 48, .div = 1, },
};

/*
 * Supported CPU rates for cpufreq/clk_set_rate:
 *  - 400 / 600 / 1200 MHz share CPLL=1200 MHz (pll=48, div=3/2/1)
 *  - 500 / 1000 MHz share CPLL=1000 MHz (pll=40, div=2/1)
 * Transitions within each group adjust only div_cortex without resetting CPLL,
 * while 1100/1150 MHz (pll=44/46, div=1) support silicon-margin tests.
 */
static const struct taurus_cpu_strap_speed taurus_cpu_rate_table[] = {
	{ .pll = 48, .div = 3, },
	{ .pll = 40, .div = 2, },
	{ .pll = 48, .div = 2, },
	{ .pll = 50, .div = 2, },
	{ .pll = 56, .div = 2, },
	{ .pll = 64, .div = 2, },
	{ .pll = 72, .div = 2, },
	{ .pll = 40, .div = 1, },
	{ .pll = 44, .div = 1, },
	{ .pll = 46, .div = 1, },
	{ .pll = 48, .div = 1, },
};

static const struct taurus_pe_speed taurus_pe_speed_table[] = {
	{ .pll = 64, .div = 2, },
};

static struct taurus_clk_param pll_cpll     = { TAURUS_CLK_PLL, TAURUS_REG_CPLL0 };
static struct taurus_clk_param pll_epll     = { TAURUS_CLK_PLL, TAURUS_REG_EPLL0 };
static struct taurus_clk_param pll_fpll     = { TAURUS_CLK_PLL, TAURUS_REG_FPLL0 };
static struct taurus_clk_param mux_cplldiv  = { TAURUS_CLK_MUX, TAURUS_REG_CPLLDIV };
static struct taurus_clk_param mux_pediv    = { TAURUS_CLK_MUX, TAURUS_REG_PEDIV };
static struct taurus_clk_param div_cplldiv  = { TAURUS_CLK_DIVIDER, TAURUS_REG_CPLLDIV };
static struct taurus_clk_param div_fplldiv  = { TAURUS_CLK_DIVIDER, TAURUS_REG_PEDIV };
static struct taurus_clk_param div_eplldiv  = { TAURUS_CLK_DIVIDER, TAURUS_REG_EPLLDIV };
static struct taurus_clk_param div_eplldiv2 = { TAURUS_CLK_DIVIDER, TAURUS_REG_EPLLDIV2 };
static struct taurus_clk_param gate_config  = { TAURUS_CLK_GATE, TAURUS_REG_GLOBAL_CONFIG };
static struct taurus_clk_param fixed_factor = { TAURUS_CLK_FIXED_FACTOR, 0 };
static struct taurus_clk_param pe_daemon    = { TAURUS_CLK_PE_DAEMON, 0 };
static struct taurus_clk_param cpu_daemon   = { TAURUS_CLK_CPU_DAEMON, 0 };

static const struct of_device_id taurus_soc_clks_ids[] __initconst = {
	{ .compatible = "realtek,taurus-pll-cpll-clk",
	  .data = (void *)&pll_cpll, },
	{ .compatible = "realtek,taurus-pll-fpll-clk",
	  .data = (void *)&pll_fpll, },
	{ .compatible = "realtek,taurus-pll-epll-clk",
	  .data = (void *)&pll_epll, },
	{ .compatible = "realtek,taurus-mux-cpu-clk",
	  .data = (void *)&mux_cplldiv, },
	{ .compatible = "realtek,taurus-mux-pe-clk",
	  .data = (void *)&mux_pediv, },
	{ .compatible = "realtek,taurus-div-cpll-clk",
	  .data = (void *)&div_cplldiv, },
	{ .compatible = "realtek,taurus-div-fpll-clk",
	  .data = (void *)&div_fplldiv, },
	{ .compatible = "realtek,taurus-div-epll-clk",
	  .data = (void *)&div_eplldiv, },
	{ .compatible = "realtek,taurus-div-epll2-clk",
	  .data = (void *)&div_eplldiv2, },
	{ .compatible = "realtek,taurus-gate-clk",
	  .data = (void *)&gate_config, },
	{ .compatible = "realtek,taurus-fixed-factor-clk",
	  .data = (void *)&fixed_factor, },
	{ .compatible = "realtek,taurus-pe-daemon-clk",
	  .data = (void *)&pe_daemon, },
	{ .compatible = "realtek,taurus-cpu-daemon-clk",
	  .data = (void *)&cpu_daemon, },
	{},
};

static bool readonly;

static unsigned long taurus_pll_recalc_rate(struct clk_hw *hw,
					    unsigned long parent_rate)
{
	struct taurus_pll_clk *pll_clk = to_taurus_pll_clk(hw);
	u32 raw, divn, prediv;
	u64 result;

	raw = taurus_clk_read(pll_clk->regs, pll_clk->reg);
	divn = ((raw >> TAURUS_DIVN_SHIFT) & clk_mask(TAURUS_DIVN_WIDTH)) +
	       TAURUS_DIVN_BASE;
	prediv = ((raw >> TAURUS_PREDIV_SHIFT) & clk_mask(TAURUS_PREDIV_WIDTH)) +
		 TAURUS_PREDIV_BASE;

	result = (u64)parent_rate * (u64)divn;
	do_div(result, prediv);
	return (unsigned long)result;
}

static long taurus_pll_round_rate(struct clk_hw *hw, unsigned long rate,
				  unsigned long *parent_rate)
{
	unsigned long mult;
	int i;

	if (!*parent_rate || (rate % (*parent_rate)) != 0)
		goto not_support;

	mult = rate / (*parent_rate);

	for (i = 0; i < ARRAY_SIZE(taurus_pll_param_table); i++) {
		if (taurus_pll_param_table[i].pll == mult)
			return rate;
	}

not_support:
	return *parent_rate;
}

static int taurus_pll_set_rate(struct clk_hw *hw, unsigned long rate,
			       unsigned long parent_rate)
{
	struct taurus_pll_clk *pll_clk = to_taurus_pll_clk(hw);
	unsigned long mult;
	u32 mask, val, divn, prediv;
	int i;

	if (!parent_rate || (rate % parent_rate) != 0)
		return 0;

	mult = rate / parent_rate;
	prediv = 0;
	divn = 0;

	for (i = 0; i < ARRAY_SIZE(taurus_pll_param_table); i++) {
		if (taurus_pll_param_table[i].pll == mult) {
			prediv = taurus_pll_param_table[i].prediv;
			divn = taurus_pll_param_table[i].divn;
		}
	}
	if (!prediv || mult != (divn / prediv))
		return 0;

	mask = (clk_mask(TAURUS_DIVN_WIDTH) << TAURUS_DIVN_SHIFT) |
	       (clk_mask(TAURUS_PREDIV_WIDTH) << TAURUS_PREDIV_SHIFT);
	val = ((divn - TAURUS_DIVN_BASE) << TAURUS_DIVN_SHIFT) |
	      ((prediv - TAURUS_PREDIV_BASE) << TAURUS_PREDIV_SHIFT);
	taurus_clk_rmw(pll_clk->regs, pll_clk->reg, mask, val);
	taurus_clk_read(pll_clk->regs, pll_clk->reg);

	return 0;
}

static const struct clk_ops taurus_pll_ops = {
	.recalc_rate	= taurus_pll_recalc_rate,
	.round_rate	= taurus_pll_round_rate,
	.set_rate	= taurus_pll_set_rate,
};

static int taurus_clk_pll(struct device_node *np, struct taurus_clk_reg *clk_reg,
			  struct taurus_clk_param *clk_param)
{
	const char *parent_name;
	struct clk_init_data init;
	struct taurus_pll_clk *pll_clk;
	struct clk *soc_clk;

	parent_name = of_clk_get_parent_name(np, 0);

	pll_clk = kzalloc(sizeof(*pll_clk), GFP_KERNEL);
	if (!pll_clk)
		return -ENOMEM;

	init.name = np->name;
	init.ops = &taurus_pll_ops;
	init.parent_names = (parent_name ? &parent_name : NULL);
	init.num_parents = (parent_name ? 1 : 0);
	init.flags = 0;

	pll_clk->hw.init = &init;
	pll_clk->regs = clk_reg;
	pll_clk->reg = clk_param->reg;

	soc_clk = clk_register(NULL, &pll_clk->hw);
	if (!IS_ERR(soc_clk))
		of_clk_add_provider(np, of_clk_src_simple_get, soc_clk);
	else
		kfree(pll_clk);

	return IS_ERR(soc_clk) ? PTR_ERR(soc_clk) : 0;
}

static unsigned long taurus_div_recalc_rate(struct clk_hw *hw,
					    unsigned long parent_rate)
{
	struct taurus_div_clk *div = to_taurus_div_clk(hw);
	u32 val;

	val = (taurus_clk_read(div->regs, div->reg) >> div->shift) &
	      clk_mask(div->width);
	return divider_recalc_rate(hw, parent_rate, val, NULL,
				   TAURUS_DIV_FLAGS, div->width);
}

static int taurus_div_determine_rate(struct clk_hw *hw,
				     struct clk_rate_request *req)
{
	struct taurus_div_clk *div = to_taurus_div_clk(hw);

	return divider_determine_rate(hw, req, NULL, div->width,
				      TAURUS_DIV_FLAGS);
}

static int taurus_div_set_rate(struct clk_hw *hw, unsigned long rate,
			       unsigned long parent_rate)
{
	struct taurus_div_clk *div = to_taurus_div_clk(hw);
	int val;

	val = divider_get_val(rate, parent_rate, NULL, div->width,
			      TAURUS_DIV_FLAGS);
	if (val < 0)
		return val;

	taurus_clk_rmw(div->regs, div->reg,
		       clk_mask(div->width) << div->shift,
		       (u32)val << div->shift);
	return 0;
}

static const struct clk_ops taurus_div_ops = {
	.recalc_rate	= taurus_div_recalc_rate,
	.determine_rate	= taurus_div_determine_rate,
	.set_rate	= taurus_div_set_rate,
};

static int taurus_clk_divider(struct device_node *np, struct taurus_clk_reg *clk_reg,
			      struct taurus_clk_param *clk_param)
{
	u8 op_shift, op_width;
	u8 init_div = 0;
	const char *parent_name;
	struct clk_init_data init = {};
	struct taurus_div_clk *div;
	struct clk *soc_clk;

	if (of_property_read_u8(np, "operate-shift", &op_shift))
		return -EPERM;
	if (op_shift >= 32)
		return -EINVAL;
	if (of_property_read_u8(np, "operate-width", &op_width))
		return -EPERM;
	if (op_width < 2 || op_width >= 32 || op_shift + op_width > 32)
		return -EINVAL;

	parent_name = of_clk_get_parent_name(np, 0);

	if (of_property_read_u8(np, "init-div", &init_div))
		init_div = 0;

	if (init_div)
		taurus_clk_rmw(clk_reg, clk_param->reg,
			       clk_mask(op_width) << op_shift,
			       ((u32)init_div << 1) << op_shift);

	div = kzalloc(sizeof(*div), GFP_KERNEL);
	if (!div)
		return -ENOMEM;

	init.name = np->name;
	init.ops = &taurus_div_ops;
	init.parent_names = parent_name ? &parent_name : NULL;
	init.num_parents = parent_name ? 1 : 0;

	div->hw.init = &init;
	div->regs = clk_reg;
	div->reg = clk_param->reg;
	div->shift = op_shift + 1;
	div->width = op_width - 1;

	soc_clk = clk_register(NULL, &div->hw);
	if (!IS_ERR(soc_clk))
		of_clk_add_provider(np, of_clk_src_simple_get, soc_clk);
	else
		kfree(div);

	return IS_ERR(soc_clk) ? PTR_ERR(soc_clk) : 0;
}

static u8 taurus_mux_get_parent(struct clk_hw *hw)
{
	struct taurus_mux_clk *mux = to_taurus_mux_clk(hw);

	return (taurus_clk_read(mux->regs, mux->reg) >> mux->shift) & 1U;
}

static int taurus_mux_set_parent(struct clk_hw *hw, u8 index)
{
	struct taurus_mux_clk *mux = to_taurus_mux_clk(hw);

	taurus_clk_rmw(mux->regs, mux->reg, BIT(mux->shift),
		       (u32)(index & 1U) << mux->shift);
	return 0;
}

static const struct clk_ops taurus_mux_ops = {
	.get_parent	= taurus_mux_get_parent,
	.set_parent	= taurus_mux_set_parent,
	.determine_rate	= __clk_mux_determine_rate,
};

static int taurus_clk_mux(struct device_node *np, struct taurus_clk_reg *clk_reg,
			  struct taurus_clk_param *clk_param)
{
	u8 op_shift, num_parents;
	const char *parent_names[2];
	struct clk_init_data init = {};
	struct taurus_mux_clk *mux;
	struct clk *soc_clk;
	int i;

	if (of_property_read_u8(np, "operate-shift", &op_shift))
		return -EPERM;
	if (op_shift >= 32)
		return -EINVAL;
	num_parents = of_clk_get_parent_count(np);
	if (num_parents != 2)
		return -EINVAL;

	for (i = 0; i < num_parents; i++)
		parent_names[i] = of_clk_get_parent_name(np, i);

	mux = kzalloc(sizeof(*mux), GFP_KERNEL);
	if (!mux)
		return -ENOMEM;

	init.name = np->name;
	init.ops = &taurus_mux_ops;
	init.parent_names = parent_names;
	init.num_parents = num_parents;

	mux->hw.init = &init;
	mux->regs = clk_reg;
	mux->reg = clk_param->reg;
	mux->shift = op_shift;

	soc_clk = clk_register(NULL, &mux->hw);
	if (!IS_ERR(soc_clk))
		of_clk_add_provider(np, of_clk_src_simple_get, soc_clk);
	else
		kfree(mux);

	return IS_ERR(soc_clk) ? PTR_ERR(soc_clk) : 0;
}

static int taurus_gate_enable(struct clk_hw *hw)
{
	struct taurus_gate_clk *gate = to_taurus_gate_clk(hw);

	taurus_clk_rmw(gate->regs, gate->reg, BIT(gate->bit),
		       gate->active_low ? 0 : BIT(gate->bit));
	return 0;
}

static void taurus_gate_disable(struct clk_hw *hw)
{
	struct taurus_gate_clk *gate = to_taurus_gate_clk(hw);

	taurus_clk_rmw(gate->regs, gate->reg, BIT(gate->bit),
		       gate->active_low ? BIT(gate->bit) : 0);
}

static int taurus_gate_is_enabled(struct clk_hw *hw)
{
	struct taurus_gate_clk *gate = to_taurus_gate_clk(hw);
	u32 val = taurus_clk_read(gate->regs, gate->reg);

	return gate->active_low ? !(val & BIT(gate->bit)) : !!(val & BIT(gate->bit));
}

static const struct clk_ops taurus_gate_ops = {
	.enable		= taurus_gate_enable,
	.disable	= taurus_gate_disable,
	.is_enabled	= taurus_gate_is_enabled,
};

static int taurus_clk_gate(struct device_node *np, struct taurus_clk_reg *clk_reg,
			   struct taurus_clk_param *clk_param)
{
	u8 op_shift;
	struct clk_init_data init = {};
	struct taurus_gate_clk *gate;
	struct clk *soc_clk;

	if (of_property_read_u8(np, "operate-shift", &op_shift))
		return -EPERM;
	if (op_shift >= 32)
		return -EINVAL;

	gate = kzalloc(sizeof(*gate), GFP_KERNEL);
	if (!gate)
		return -ENOMEM;

	init.name = np->name;
	init.ops = &taurus_gate_ops;

	gate->hw.init = &init;
	gate->regs = clk_reg;
	gate->reg = clk_param->reg;
	gate->bit = op_shift;
	gate->active_low = of_property_read_bool(np, "active-low");

	soc_clk = clk_register(NULL, &gate->hw);
	if (!IS_ERR(soc_clk))
		of_clk_add_provider(np, of_clk_src_simple_get, soc_clk);
	else
		kfree(gate);

	return IS_ERR(soc_clk) ? PTR_ERR(soc_clk) : 0;
}

static int taurus_clk_fixed_factor(struct device_node *np,
				   struct taurus_clk_reg *clk_reg,
				   struct taurus_clk_param *clk_param)
{
	unsigned int mult, div;
	const char *parent_name;
	struct clk *soc_clk;

	if (of_property_read_u32(np, "fixed-mult", &mult))
		mult = 1;
	if (of_property_read_u32(np, "fixed-div", &div))
		div = 1;

	parent_name = of_clk_get_parent_name(np, 0);

	soc_clk = clk_register_fixed_factor(NULL, np->name, parent_name, 0,
					    mult, div);
	if (!IS_ERR(soc_clk))
		of_clk_add_provider(np, of_clk_src_simple_get, soc_clk);

	return IS_ERR(soc_clk) ? PTR_ERR(soc_clk) : 0;
}

static int taurus_clk_pe_daemon(struct device_node *np,
				struct taurus_clk_reg *clk_reg,
				struct taurus_clk_param *clk_param)
{
	return 0;
}

static unsigned long taurus_cpu_recalc_rate(struct clk_hw *hw,
					    unsigned long parent_rate)
{
	struct taurus_cpu_daemon *cpud = to_taurus_cpu_daemon(hw);
	unsigned long ref_rate;
	u32 pll0, cplldiv;
	u32 prediv, mult, div, f2c_div;
	u64 result;

	cplldiv = taurus_clk_read(cpud->regs, TAURUS_REG_CPLLDIV);
	if (cplldiv & BIT(TAURUS_CPLLDIV_CF_SEL))
		pll0 = taurus_clk_read(cpud->regs, TAURUS_REG_FPLL0);
	else
		pll0 = taurus_clk_read(cpud->regs, TAURUS_REG_CPLL0);

	if (!((pll0 >> TAURUS_CPLL_RSTB_SHIFT) & clk_mask(TAURUS_CPLL_RSTB_WIDTH)))
		return 0;

	mult = (pll0 & clk_mask(TAURUS_DIVN_WIDTH)) + TAURUS_DIVN_BASE;
	prediv = ((pll0 >> TAURUS_PREDIV_SHIFT) & clk_mask(TAURUS_PREDIV_WIDTH)) +
		 TAURUS_PREDIV_BASE;
	div = (cplldiv & clk_mask(TAURUS_CPLLDIV_CORTEX_WIDTH)) >> 1;

	if (div == 0)
		div = 1;

	ref_rate = cpud->ref_rate;
	result = (u64)ref_rate * (u64)mult;
	do_div(result, prediv);
	if (cplldiv & BIT(TAURUS_CPLLDIV_CF_SEL)) {
		f2c_div = ((cplldiv >> TAURUS_CPLLDIV_F2C_SHIFT) &
			   clk_mask(TAURUS_CPLLDIV_F2C_WIDTH)) >> 1;
		if (f2c_div > 1)
			do_div(result, f2c_div);
	} else {
		do_div(result, div);
	}

	return (unsigned long)result;
}

static long taurus_cpu_round_rate(struct clk_hw *hw, unsigned long rate,
				  unsigned long *parent_rate)
{
	struct taurus_cpu_daemon *cpud = to_taurus_cpu_daemon(hw);
	unsigned long ref_rate, target;
	u32 mult, div;
	int i;

	ref_rate = cpud->ref_rate;
	for (i = 0; i < ARRAY_SIZE(taurus_cpu_rate_table); i++) {
		mult = taurus_cpu_rate_table[i].pll;
		div = taurus_cpu_rate_table[i].div;
		target = ref_rate * mult / div;
		if (rate == target)
			return target;
	}

	return *parent_rate;
}

static int taurus_cpu_wait_cpll_lock(struct taurus_cpu_daemon *cpud)
{
	unsigned int i;

	for (i = 0; i < TAURUS_DELAY_PLL_FOR_LOCK / 10; i++) {
		if (taurus_clk_read(cpud->regs, TAURUS_REG_SYS_INT) &
		    BIT(TAURUS_SYS_INT_CPLL_LOCK))
			return 0;
		udelay(10);
	}

	return -ETIMEDOUT;
}

static int taurus_cpu_program_clock(struct taurus_cpu_daemon *cpud, u32 div,
				    u32 prediv, u32 divn, bool same_pll)
{
	u32 v;

	taurus_clk_rmw(cpud->regs, TAURUS_REG_CPLLDIV,
		       BIT(TAURUS_CPLLDIV_CF_SEL), BIT(TAURUS_CPLLDIV_CF_SEL));
	taurus_clk_read(cpud->regs, TAURUS_REG_CPLLDIV);
	udelay(TAURUS_DELAY_PLL_FOR_SWITCH);

	v = taurus_clk_read(cpud->regs, TAURUS_REG_CPLLDIV);
	if (!(v & BIT(TAURUS_CPLLDIV_CF_SEL)))
		return -EIO;

	if (!same_pll) {
		taurus_clk_rmw(cpud->regs, TAURUS_REG_CPLL0,
			       clk_mask(TAURUS_CPLL_RSTB_WIDTH) << TAURUS_CPLL_RSTB_SHIFT,
			       0);
		taurus_clk_read(cpud->regs, TAURUS_REG_CPLL0);
		udelay(TAURUS_DELAY_PLL_FOR_RESET);

		taurus_clk_rmw(cpud->regs, TAURUS_REG_CPLL0,
			       (clk_mask(TAURUS_DIVN_WIDTH) << TAURUS_DIVN_SHIFT) |
			       (clk_mask(TAURUS_PREDIV_WIDTH) << TAURUS_PREDIV_SHIFT) |
			       BIT(TAURUS_PREDIV_BPS_SHIFT),
			       ((divn - TAURUS_DIVN_BASE) << TAURUS_DIVN_SHIFT) |
			       ((prediv - TAURUS_PREDIV_BASE) << TAURUS_PREDIV_SHIFT));
		taurus_clk_read(cpud->regs, TAURUS_REG_CPLL0);
		taurus_clk_rmw(cpud->regs, TAURUS_REG_CPLLDIV,
			       BIT(TAURUS_CPLLDIV_MODE_OVERRIDE),
			       BIT(TAURUS_CPLLDIV_MODE_OVERRIDE));
		taurus_clk_read(cpud->regs, TAURUS_REG_CPLLDIV);

		taurus_clk_rmw(cpud->regs, TAURUS_REG_CPLL0,
			       BIT(TAURUS_CPLL_RSTB_SHIFT),
			       BIT(TAURUS_CPLL_RSTB_SHIFT));
		taurus_clk_read(cpud->regs, TAURUS_REG_CPLL0);
		if (taurus_cpu_wait_cpll_lock(cpud))
			pr_warn("taurus-clk: CPLL lock timeout, continuing\n");
		udelay(TAURUS_DELAY_PLL_FOR_SWITCH);
	} else {
		taurus_clk_rmw(cpud->regs, TAURUS_REG_CPLLDIV,
			       BIT(TAURUS_CPLLDIV_MODE_OVERRIDE),
			       BIT(TAURUS_CPLLDIV_MODE_OVERRIDE));
		taurus_clk_read(cpud->regs, TAURUS_REG_CPLLDIV);
	}

	taurus_clk_rmw(cpud->regs, TAURUS_REG_CPLLDIV,
		       clk_mask(TAURUS_CPLLDIV_CORTEX_WIDTH) |
		       BIT(TAURUS_CPLLDIV_OVERRIDE),
		       (div << 1) | BIT(TAURUS_CPLLDIV_OVERRIDE));
	taurus_clk_read(cpud->regs, TAURUS_REG_CPLLDIV);
	udelay(TAURUS_DELAY_PLL_FOR_SWITCH);

	taurus_clk_rmw(cpud->regs, TAURUS_REG_CPLLDIV,
		       BIT(TAURUS_CPLLDIV_CF_SEL), 0);
	taurus_clk_read(cpud->regs, TAURUS_REG_CPLLDIV);
	udelay(TAURUS_DELAY_PLL_FOR_SWITCH);

	return 0;
}

static int taurus_cpu_apply_rate_locked(struct taurus_cpu_daemon *cpud,
					unsigned long rate)
{
	u32 cpll0, cplldiv, fpll0, pediv;
	u32 cur_divn, cur_prediv, cur_div, cur_rstb;
	unsigned long ref_rate;
	unsigned long long target;
	u32 mult = 0, div = 0, prediv = 0, divn = 0;
	bool same_pll;
	int ret, i;

	ref_rate = cpud->ref_rate;
	for (i = 0; i < ARRAY_SIZE(taurus_cpu_rate_table); i++) {
		u32 t_mult = taurus_cpu_rate_table[i].pll;
		u32 t_div = taurus_cpu_rate_table[i].div;

		target = (u64)ref_rate * (u64)t_mult;
		do_div(target, t_div);
		if (rate == target) {
			mult = t_mult;
			div = t_div;
			break;
		}
	}

	if (mult == 0)
		return -EINVAL;

	for (i = 0; i < ARRAY_SIZE(taurus_pll_param_table); i++) {
		if (taurus_pll_param_table[i].pll == mult) {
			prediv = taurus_pll_param_table[i].prediv;
			divn = taurus_pll_param_table[i].divn;
			break;
		}
	}

	if (!prediv || mult != (divn / prediv))
		return -EINVAL;

	cplldiv = taurus_clk_read(cpud->regs, TAURUS_REG_CPLLDIV);
	cpll0 = taurus_clk_read(cpud->regs, TAURUS_REG_CPLL0);
	fpll0 = taurus_clk_read(cpud->regs, TAURUS_REG_FPLL0);
	pediv = taurus_clk_read(cpud->regs, TAURUS_REG_PEDIV);

	cur_divn = (cpll0 & clk_mask(TAURUS_DIVN_WIDTH)) + TAURUS_DIVN_BASE;
	cur_prediv = ((cpll0 >> TAURUS_PREDIV_SHIFT) & clk_mask(TAURUS_PREDIV_WIDTH)) +
		     TAURUS_PREDIV_BASE;
	cur_rstb = (cpll0 >> TAURUS_CPLL_RSTB_SHIFT) & clk_mask(TAURUS_CPLL_RSTB_WIDTH);
	cur_div = (cplldiv & clk_mask(TAURUS_CPLLDIV_CORTEX_WIDTH)) >> 1;
	if (cur_div == 0)
		cur_div = 1;

	same_pll = !(cpll0 & BIT(TAURUS_PREDIV_BPS_SHIFT)) &&
		   cur_divn == divn && cur_prediv == prediv && cur_rstb != 0;

	if (!(cplldiv & BIT(TAURUS_CPLLDIV_CF_SEL)) && same_pll &&
	    (cplldiv & BIT(TAURUS_CPLLDIV_OVERRIDE)) && cur_div == div)
		return 0;

	/*
	 * Never reset/reprogram CPLL while Packet Engine is clocked from it
	 * (PEDIV.offload_sel=1). Same-PLL cortex divider transitions (e.g.
	 * 400/600/1200 MHz at CPLL=1200 or 500/1000 MHz at CPLL=1000) never
	 * disturb CPLL and remain safe.
	 */
	if (!same_pll && (pediv & BIT(TAURUS_PEDIV_OFFLOAD_SEL)))
		return -EBUSY;

	if (!((fpll0 >> TAURUS_CPLL_RSTB_SHIFT) & clk_mask(TAURUS_CPLL_RSTB_WIDTH)))
		return -EIO;

	ret = taurus_cpu_program_clock(cpud, div, prediv, divn, same_pll);
	if (ret)
		return ret;

	pr_debug("taurus-clk: change CPU frequency to %lu MHz\n", rate / 1000000);

	return 0;
}

static int taurus_cpu_set_rate(struct clk_hw *hw, unsigned long rate,
			       unsigned long parent_rate)
{
	struct taurus_cpu_daemon *cpud = to_taurus_cpu_daemon(hw);
	int ret;

	if (readonly)
		return 0;

	mutex_lock(&cpud->mlock);
	if (cpud->rebooting) {
		mutex_unlock(&cpud->mlock);
		return 0;
	}
	ret = taurus_cpu_apply_rate_locked(cpud, rate);
	mutex_unlock(&cpud->mlock);
	return ret;
}

static int taurus_cpu_reboot_notify(struct notifier_block *nb,
				    unsigned long action, void *data)
{
	struct taurus_cpu_daemon *cpud =
		container_of(nb, struct taurus_cpu_daemon, reboot_nb);

	mutex_lock(&cpud->mlock);
	cpud->rebooting = true;
	if (!readonly && cpud->strap_rate)
		taurus_cpu_apply_rate_locked(cpud, cpud->strap_rate);
	mutex_unlock(&cpud->mlock);

	return NOTIFY_DONE;
}

static int taurus_cpu_init(struct clk_hw *hw)
{
	struct taurus_cpu_daemon *cpud = to_taurus_cpu_daemon(hw);

	taurus_clk_write(cpud->regs, TAURUS_REG_CPLLMUX, TAURUS_CPLLMUX_MAGIC);
	taurus_clk_read(cpud->regs, TAURUS_REG_CPLLMUX);
	return 0;
}

static const struct clk_ops taurus_cpu_ops = {
	.recalc_rate	= taurus_cpu_recalc_rate,
	.round_rate	= taurus_cpu_round_rate,
	.set_rate	= taurus_cpu_set_rate,
	.init		= taurus_cpu_init,
};

static int taurus_clk_cpu_daemon(struct device_node *np,
				 struct taurus_clk_reg *clk_reg,
				 struct taurus_clk_param *clk_param)
{
	const char *parent_names[TAURUS_CPUD_CLKS_NUM];
	unsigned long ref_rate, min_rate, max_rate;
	int i;
	struct clk *cpu_clk;
	int strap;
	u32 cplldiv;
	unsigned long mult, div;
	u64 rate;
	struct clk_init_data init;
	struct taurus_cpu_daemon *cpud;

	readonly = of_property_read_bool(np, "read-only");

	cpud = kzalloc(sizeof(*cpud), GFP_KERNEL);
	if (!cpud)
		return -ENOMEM;

	for (i = 0; i < TAURUS_CPUD_CLKS_NUM; i++) {
		cpud->clks[i] = of_clk_get(np, i);
		if (IS_ERR(cpud->clks[i])) {
			int ret = PTR_ERR(cpud->clks[i]);

			kfree(cpud);
			return ret;
		}
		parent_names[i] = __clk_get_name(cpud->clks[i]);
	}

	ref_rate = clk_get_rate(cpud->clks[TAURUS_CPUD_REF]);
	cpud->ref_rate = ref_rate;
	min_rate = ref_rate * taurus_cpu_strap_speed_table[0].pll /
		   taurus_cpu_strap_speed_table[0].div;
	max_rate = ref_rate * taurus_cpu_strap_speed_table[7].pll /
		   taurus_cpu_strap_speed_table[7].div;

	strap = (taurus_clk_read(clk_reg, TAURUS_REG_STRAP) >>
		 TAURUS_STRAP_SPEED_SHIFT) & clk_mask(TAURUS_STRAP_SPEED_WIDTH);
	mult = taurus_cpu_strap_speed_table[strap].pll;
	div = taurus_cpu_strap_speed_table[strap].div;
	rate = (u64)ref_rate * (u64)mult;
	do_div(rate, div);
	cpud->strap_rate = (unsigned long)rate;

	cplldiv = taurus_clk_read(clk_reg, TAURUS_REG_CPLLDIV);
	if (cplldiv & BIT(TAURUS_CPLLDIV_MODE_OVERRIDE)) {
		pr_info("taurus-clk: CPLL clock has been initialized, skip CPLL init\n");
	} else {
		clk_set_rate(cpud->clks[TAURUS_CPUD_CPLL], ref_rate * mult);
		rate = clk_get_rate(cpud->clks[TAURUS_CPUD_MUX_CPU]) / div + 1;
		clk_set_rate(cpud->clks[TAURUS_CPUD_DIV_CORTEX], rate);
	}

	init.name = np->name;
	init.ops = &taurus_cpu_ops;
	init.parent_names = &parent_names[TAURUS_CPUD_DIV_CORTEX];
	init.num_parents = 1;
	init.flags = CLK_GET_RATE_NOCACHE;

	mutex_init(&cpud->mlock);
	cpud->regs = clk_reg;
	cpud->hw.init = &init;

	cpu_clk = clk_register(NULL, &cpud->hw);
	if (!IS_ERR(cpu_clk)) {
		of_clk_add_provider(np, of_clk_src_simple_get, cpu_clk);
		clk_set_min_rate(cpu_clk, min_rate);
		clk_set_max_rate(cpu_clk, max_rate);
		taurus_cpu_clk_dev = cpud;
	} else {
		for (i = 0; i < TAURUS_CPUD_CLKS_NUM; i++)
			clk_put(cpud->clks[i]);
		kfree(cpud);
	}

	return IS_ERR(cpu_clk) ? PTR_ERR(cpu_clk) : 0;
}

static int __init taurus_cpu_reboot_init(void)
{
	if (!taurus_cpu_clk_dev)
		return 0;

	taurus_cpu_clk_dev->reboot_nb.notifier_call = taurus_cpu_reboot_notify;
	return register_reboot_notifier(&taurus_cpu_clk_dev->reboot_nb);
}
late_initcall(taurus_cpu_reboot_init);

static int (*taurus_clk_setup_fns[])(struct device_node *np,
				     struct taurus_clk_reg *clk_reg,
				     struct taurus_clk_param *clk_param) = {
	[TAURUS_CLK_PLL]		= taurus_clk_pll,
	[TAURUS_CLK_DIVIDER]		= taurus_clk_divider,
	[TAURUS_CLK_MUX]		= taurus_clk_mux,
	[TAURUS_CLK_GATE]		= taurus_clk_gate,
	[TAURUS_CLK_FIXED_FACTOR]	= taurus_clk_fixed_factor,
	[TAURUS_CLK_PE_DAEMON]		= taurus_clk_pe_daemon,
	[TAURUS_CLK_CPU_DAEMON]		= taurus_clk_cpu_daemon,
};

static void __init taurus_pe_ensure_fpll_clk(struct taurus_clk_reg *clk_reg)
{
	u32 pediv, fpll0, rst, mask, val;

	pediv = taurus_clk_read(clk_reg, TAURUS_REG_PEDIV);
	if (!(pediv & BIT(TAURUS_PEDIV_OFFLOAD_SEL)))
		return;

	/*
	 * Switch mux_pe from CPLL (div_c2f) back to FPLL (div_fpll) only when
	 * FPLL is active and both Taroko RCPU cores are held in reset so any
	 * bootloader-owned PE is never glitched.
	 */
	fpll0 = taurus_clk_read(clk_reg, TAURUS_REG_FPLL0);
	rst = taurus_clk_read(clk_reg, TAURUS_REG_BLOCK_RESET);
	if (!((fpll0 >> TAURUS_CPLL_RSTB_SHIFT) & clk_mask(TAURUS_CPLL_RSTB_WIDTH)) ||
	    (rst & TAURUS_RST_ALL_RCPU_MASK) != TAURUS_RST_ALL_RCPU_MASK) {
		pr_warn("taurus-clk: PEDIV.offload_sel=1 kept (fpll0=0x%08x rst=0x%08x)\n",
			fpll0, rst);
		return;
	}

	mask = BIT(TAURUS_PEDIV_OFFLOAD_SEL);
	val = 0;
	if (!(pediv & TAURUS_PEDIV_FPLL_DIV_MASK)) {
		mask |= TAURUS_PEDIV_FPLL_DIV_MASK;
		val |= TAURUS_PEDIV_FPLL_DIV_DEF;
	}
	taurus_clk_rmw(clk_reg, TAURUS_REG_PEDIV, mask, val);
	pediv = taurus_clk_read(clk_reg, TAURUS_REG_PEDIV);
	udelay(TAURUS_DELAY_PLL_FOR_SWITCH);

	pr_info("taurus-clk: switched idle PE clock mux from CPLL to FPLL (PEDIV=0x%08x)\n",
		pediv);
}

static void __init taurus_soc_clks_setup(struct device_node *np)
{
	struct device_node *childnp;
	const struct of_device_id *clk_id;
	struct taurus_clk_param *clk_param;
	struct taurus_clk_reg *soc_clk_reg;

	soc_clk_reg = kzalloc(sizeof(*soc_clk_reg), GFP_KERNEL);
	if (!soc_clk_reg)
		return;

	spin_lock_init(&soc_clk_reg->regs_lock);
	soc_clk_reg->glb = syscon_regmap_lookup_by_compatible("realtek,taurus-soc");
	if (IS_ERR(soc_clk_reg->glb)) {
		soc_clk_reg->glb = NULL;
		soc_clk_reg->regbase = of_iomap(np, 0);
		if (!soc_clk_reg->regbase) {
			kfree(soc_clk_reg);
			return;
		}
	}
	taurus_pe_ensure_fpll_clk(soc_clk_reg);

	for_each_child_of_node(np, childnp) {
		clk_id = of_match_node(taurus_soc_clks_ids, childnp);
		if (!clk_id)
			continue;

		clk_param = (struct taurus_clk_param *)clk_id->data;
		if (taurus_clk_setup_fns[clk_param->type](childnp, soc_clk_reg,
							  clk_param))
			pr_err("taurus-clk: setup(%s) failed\n", childnp->name);
	}

	pr_info("taurus-clk: soc clks setup finished\n");
}
CLK_OF_DECLARE(taurus_soc_clks, "realtek,taurus-soc-clks", taurus_soc_clks_setup);
