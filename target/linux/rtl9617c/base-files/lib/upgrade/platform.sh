RAMFS_COPY_BIN='fitblk fit_check_sign'

REQUIRE_IMAGE_METADATA=1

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
	youhua,pt1570-r10-4ge)
		pt1570_check_fit_volume && fit_check_image "$1"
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
	youhua,pt1570-r10-4ge)
		pt1570_check_fit_volume && fit_do_upgrade "$1"
		;;
	*)
		echo "Unsupported board: $board" >&2
		return 1
		;;
	esac
}
