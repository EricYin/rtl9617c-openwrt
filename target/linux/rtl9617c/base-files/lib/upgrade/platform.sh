RAMFS_COPY_BIN='fitblk fit_check_sign'

REQUIRE_IMAGE_METADATA=1

rtl9617c_filter_conffiles() {
	local file="$1"
	local tmp="${file}.rtl9617c"
	local path

	[ -f "$file" ] || return 0
	: > "$tmp"
	while IFS= read -r path; do
		case "$path" in
		/etc/openclash/cache.db)
			continue
			;;
		/etc/openclash/core/*)
			# Skip bundled Clash/Mihomo binaries when identical to /rom
			# (saves ~55 MB / ~30s during backup while keeping custom cores).
			if [ -f "/rom$path" ] && cmp -s "$path" "/rom$path"; then
				continue
			fi
			;;
		esac
		printf '%s\n' "$path" >> "$tmp"
	done < "$file"
	mv -f "$tmp" "$file"
}
append sysupgrade_init_conffiles rtl9617c_filter_conffiles

platform_pre_upgrade() {
	local name c

	# Keep optical LEDs off during upgrade instead of stuck blinking after pon-oamd exits.
	for name in LED_PON LED_LOS; do
		[ -w "/sys/class/leds/$name/trigger" ] && printf 'none\n' > "/sys/class/leds/$name/trigger" 2>/dev/null
		[ -w "/sys/class/leds/$name/brightness" ] && printf '0\n' > "/sys/class/leds/$name/brightness" 2>/dev/null
	done

	# Quiesce Taroko MIPS32 Packet Engines before UBI flash & reboot -f.
	if [ -d /sys/kernel/rtl9617c_pe ]; then
		for c in 0 1; do
			[ -w "/sys/kernel/rtl9617c_pe/pe${c}/enable" ] && \
				printf '0\n' > "/sys/kernel/rtl9617c_pe/pe${c}/enable" 2>/dev/null || :
		done
	fi

	sync
}

pt1570_check_fit_volume() {
	local ubidev

	ubidev=$(nand_find_ubi ubi_device)
	if [ -z "$ubidev" ] || [ -z "$(nand_find_volume "$ubidev" fit)" ]; then
		echo "PT1570-H10-CU sysupgrade requires an existing OpenWrt fit UBI volume." >&2
		return 1
	fi
}

platform_check_image() {
	local board=$(board_name)

	[ "$#" -gt 1 ] && return 1

	case "$board" in
	youhua,pt1570-h10-cu-2p5g)
		pt1570_check_fit_volume && fit_check_image "$1"
		;;
	youhua,pt1500-h10-2p5g|\
	youhua,pt1500-h01-2p5g|\
	tianyi,tyfza1-2p5g)
		fit_check_image "$1"
		return $?
		;;
	*)
		echo "Unsupported board: $board" >&2
		return 1
		;;
	esac
}

platform_do_upgrade() {
	local board=$(board_name)

	case "$board" in
	youhua,pt1570-h10-cu-2p5g)
		pt1570_check_fit_volume && fit_do_upgrade "$1"
		;;
	youhua,pt1500-h10-2p5g|\
	youhua,pt1500-h01-2p5g|\
	tianyi,tyfza1-2p5g)
		fit_do_upgrade "$1"
		;;
	*)
		echo "Unsupported board: $board" >&2
		return 1
		;;
	esac
}
