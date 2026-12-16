#!/bin/sh
# 检查 fakeflow / luci-app-fakeflow 运行时依赖是否已安装。
# 支持 opkg（OpenWrt 24.10）与 apk（OpenWrt 25.12）。
# 用法：sh check-fakeflow-deps.sh

PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH
WORK="${TMPDIR:-/tmp}/fakeflow-deps.$$"
cleanup() {
	rm -f "$WORK/installed" "$WORK/provides" 2>/dev/null
	rmdir "$WORK" 2>/dev/null
}
trap cleanup EXIT INT TERM
mkdir -p "$WORK" || exit 2

INSTALLED="$WORK/installed"
PROVIDES="$WORK/provides"
: > "$PROVIDES"

if command -v opkg >/dev/null 2>&1; then
	MANAGER="opkg"
	opkg list-installed 2>/dev/null | awk 'NF { print $1 }' | tr -d '\r' | sort -u > "$INSTALLED"
	if [ -r /usr/lib/opkg/status ]; then
		awk '
			/^Package:[ \t]/ { print $2 }
			/^Provides:[ \t]/ {
				sub(/^Provides:[ \t]*/, "")
				n = split($0, a, ",")
				for (i = 1; i <= n; i++) {
					split(a[i], b, " ")
					if (b[1] != "") print b[1]
				}
			}
		' /usr/lib/opkg/status | tr -d '\r' | sort -u > "$PROVIDES"
	fi
elif command -v apk >/dev/null 2>&1; then
	MANAGER="apk"
	if apk list --manifest >/dev/null 2>&1; then
		apk list --manifest 2>/dev/null | awk 'NF { print $1 }' | tr -d '\r' | sort -u > "$INSTALLED"
	elif [ -r /lib/apk/db/installed ]; then
		# apk-tools 2 的文本数据库回退
		awk '/^P:/ { print substr($0, 3) }' /lib/apk/db/installed | tr -d '\r' | sort -u > "$INSTALLED"
		awk '
			/^p:/ {
				line = substr($0, 3)
				n = split(line, a, " ")
				for (i = 1; i <= n; i++) {
					split(a[i], b, "=")
					if (b[1] != "") print b[1]
				}
			}
		' /lib/apk/db/installed | tr -d '\r' | sort -u > "$PROVIDES"
	else
		echo "错误：无法通过 apk 获取已安装软件包列表。" >&2
		exit 2
	fi
else
	echo "错误：未检测到 opkg 或 apk，无法检查依赖。" >&2
	exit 2
fi

is_installed() {
	pkg="$1"
	grep -qxF "$pkg" "$INSTALLED" 2>/dev/null && return 0
	grep -qxF "$pkg" "$PROVIDES" 2>/dev/null && return 0
	# apk 会解析 ABI 包名和虚拟 Provides（apk-tools 3 使用二进制数据库）
	if [ "$MANAGER" = "apk" ] && apk info -e "$pkg" >/dev/null 2>&1; then
		return 0
	fi
	# 兼容 OpenWrt 的 ABI 版本化包名，如 libbpf1、libelf1、libubox20240329
	grep -Eq "^${pkg}[0-9]+$" "$INSTALLED" 2>/dev/null && return 0
	return 1
}

TOTAL=0
OK=0
MISSING=""

check_group() {
	title="$1"
	shift
	echo
	echo "== $title =="
	for pkg in "$@"; do
		TOTAL=$((TOTAL + 1))
		if is_installed "$pkg"; then
			printf '  [OK]    %s\n' "$pkg"
			OK=$((OK + 1))
		else
			printf '  [缺失]  %s\n' "$pkg"
			MISSING="${MISSING}${pkg}
"
		fi
	done
}

echo "FakeFlow 依赖检查"
echo "包管理器：$MANAGER"

check_group "fakeflow 依赖" \
	libbpf libelf zlib ip-full tc-full \
	kmod-sched-core kmod-sched-bpf kmod-dummy kmod-tun

check_group "luci-app-fakeflow 依赖" \
	fakeflow luci-base rpcd uci jshn jsonfilter

echo
echo "检查完成：共 $TOTAL 项，已安装 $OK 项，缺失 $((TOTAL - OK)) 项"

if [ -n "$MISSING" ]; then
	echo "缺失的依赖包："
	printf '%s' "$MISSING" | while IFS= read -r pkg; do
		[ -n "$pkg" ] && printf '  - %s\n' "$pkg"
	done
	exit 1
fi

echo "所有依赖包均已安装。"
exit 0
