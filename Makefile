.PHONY: help check sync pack

PKG_NAME ?= fakeflow
VERSION ?= 0.1.0
SDK_DIR ?= $(HOME)/openwrt-sdk

help:
	@echo "Targets:"
	@echo "  make check   - 检查 shell/js/json 语法与脚本结构"
	@echo "  make sync    - 同步 fakeflow 与 luci-app-fakeflow 到 $(SDK_DIR)/package/"
	@echo "  make pack    - 打包当前仓库源码为发布归档"

check:
	@for f in \
		fakeflow/openwrt/fakeflow.init \
		luci-app-fakeflow/root/usr/libexec/rpcd/fakeflow; do \
		if [ -f "$$f" ]; then \
			sh -n "$$f" || exit 1; \
		fi; \
	done
	@if command -v node >/dev/null 2>&1; then \
		for js in \
			luci-app-fakeflow/htdocs/luci-static/resources/view/fakeflow.js \
			luci-app-fakeflow/htdocs/luci-static/resources/fakeflow/config.js; do \
			if [ -f "$$js" ]; then \
				node --check "$$js" || exit 1; \
			fi; \
		done; \
	fi
	@if command -v python3 >/dev/null 2>&1; then \
		for j in \
			luci-app-fakeflow/root/usr/share/rpcd/acl.d/luci-app-fakeflow.json \
			luci-app-fakeflow/root/usr/share/luci/menu.d/luci-app-fakeflow.json; do \
			if [ -f "$$j" ]; then \
				python3 -m json.tool "$$j" >/dev/null || exit 1; \
			fi; \
		done; \
	fi

sync:
	@test -d "$(SDK_DIR)/package" || (echo "SDK_DIR not found: $(SDK_DIR)" && exit 1)
	@for d in fakeflow luci-app-fakeflow; do \
		if [ -d "$$d" ]; then \
			rm -rf "$(SDK_DIR)/package/$$d"; \
			cp -r "$$d" "$(SDK_DIR)/package/"; \
		elif [ -d "package/$$d" ]; then \
			rm -rf "$(SDK_DIR)/package/$$d"; \
			cp -r "package/$$d" "$(SDK_DIR)/package/"; \
		fi; \
	done

pack:
	@mkdir -p dist
	@tar -czf "dist/$(PKG_NAME)-$(VERSION).tar.gz" \
		--exclude='.git' --exclude='dist' --exclude='sdk' --exclude='.github' .
