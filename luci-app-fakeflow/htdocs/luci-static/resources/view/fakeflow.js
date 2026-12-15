'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require poll';
'require fakeflow.config as config';

var get = rpc.declare({ object: 'fakeflow', method: 'get', expect: { '': {} } });
var status = rpc.declare({ object: 'fakeflow', method: 'status', expect: { '': {} } });
var validate = rpc.declare({ object: 'fakeflow', method: 'validate', params: ['config'], expect: { '': {} } });
var save = rpc.declare({ object: 'fakeflow', method: 'save',
	params: ['config', 'revision', 'enabled', 'autostart', 'apply'], expect: { '': {} } });
var action = rpc.declare({ object: 'fakeflow', method: 'action', params: ['action'], expect: { '': {} } });
var presetsSave = rpc.declare({ object: 'fakeflow', method: 'presets_save',
	params: ['preset_type', 'preset_name', 'preset_host', 'preset_sip', 'preset_action'], expect: { '': {} } });
var payloadCapture = rpc.declare({ object: 'fakeflow', method: 'payload_capture',
	params: ['host', 'port'], expect: { '': {} } });
var payloadMock = rpc.declare({ object: 'fakeflow', method: 'payload_mock',
	params: ['kind', 'size'], expect: { '': {} } });
var payloadDelete = rpc.declare({ object: 'fakeflow', method: 'payload_delete',
	params: ['name'], expect: { '': {} } });
var payloadUpload = rpc.declare({ object: 'fakeflow', method: 'payload_upload',
	params: ['proto', 'name', 'data'], expect: { '': {} } });

function decode(value, fallback) { try { return JSON.parse(value); } catch (_) { return fallback; } }
function flag(s, tab, key, title, description) {
	var o = s.taboption(tab, form.Flag, key, title, description);
	o.rmempty = false; o.retain = true; return o;
}
function select(s, tab, key, title, choices, description) {
	var o = s.taboption(tab, form.ListValue, key, title, description);
	choices.forEach(function(c) { o.value(c[0], c[1]); }); o.rmempty = false; return o;
}
function value(s, tab, key, title, description) {
	var o = s.taboption(tab, form.Value, key, title, description), spec = config.fields[key];
	if (spec && spec[0] === 'number') o.datatype = 'and(uinteger,range(' + spec[2] + ',' + spec[3] + '))';
	o.rmempty = false; o.retain = true; return o;
}
/* A config-backed field that is edited only through custom widgets. It still
 * participates in JSONMap parse/serialize so its value is saved to UCI. */
function hidden(s, tab, key) {
	var o = s.taboption(tab, form.Value, key);
	/* Empty rotation/active lists are valid (e.g. HTTP not selected, or no
	 * binary payload activated); allow empty here and let backend validation
	 * decide whether the selected payload type actually needs entries. */
	o.rmempty = true; o.retain = true;
	/* Must be a real LuCI UI widget (ui.Hiddenfield), not a raw <input>:
	 * form.Value#formvalue() reads the registered widget instance, and a raw
	 * element yields null, causing JSONMap.parse() to drop the field. */
	o.renderWidget = function(section_id, option_index, cfgvalue) {
		var v = (cfgvalue !== undefined && cfgvalue !== null) ? cfgvalue : this.cfgvalue(section_id);
		return new ui.Hiddenfield(String(v == null ? '' : v), { id: this.cbid(section_id) }).render();
	};
	return o;
}

return view.extend({
	load: function() { return get(); },
	render: function(data) {
		if (!data.ok) throw new Error(data.message || '无法读取 FakeFlow 配置。');
		var self = this;
		this.revision = data.revision;
		this.presets = decode(data.presets, { domains: [], sip_uris: [] });
		this.payloads = decode(data.payloads, []);

		var model = config.parse(data.config);
		this.initialModel = model;
		model.settings.service_enabled = data.enabled ? '1' : '0';
		model.settings.autostart = data.autostart ? '1' : '0';

		var m = this.map = new form.JSONMap(model, 'FakeFlow',
			'配置 TCP / UDP 假载荷注入。保存前会验证配置及载荷文件；“保存并应用”会重启或停止服务。');
		m.readonly = !L.hasViewPermission();
		var s = m.section(form.NamedSection, 'settings', 'settings');
		s.tab('service', '服务');
		flag(s, 'service', 'service_enabled', '启用服务');
		flag(s, 'service', 'autostart', '开机启动', '同时启用服务后，设备重启时才会自动运行。');

		/* Keep exactly the original four tabs. New injection/filter/payload
		 * fields are folded into these tabs instead of adding new ones, so
		 * the tab layout stays identical to the working upstream version. */
		s.tab('tcp', 'TCP'); s.tab('udp', 'UDP'); s.tab('injection', '注入'); s.tab('runtime', '运行参数');

			flag(s, 'tcp', 'tcp_enabled', '启用 TCP');
			select(s, 'tcp', 'tcp_directions', '触发方向', [
				['both', '主动和被动连接'], ['active', '主动连接'], ['passive', '被动连接']]);
			var oTcpPayload = select(s, 'tcp', 'tcp_payload', '载荷类型',
				[['http', 'HTTP'], ['tls', 'HTTPS (TLS ClientHello)'], ['https', 'HTTPS (别名)'], ['custom', '二进制载荷文件']]);
			oTcpPayload.onchange = function() { self.repaintDynamicWidgets(); };

			/* Hidden model fields: domain rotation list and per-protocol active
			 * payload names. They are part of the JSONMap so they serialize into
			 * the UCI config, but the UI edits them through the widgets below. */
			hidden(s, 'tcp', 'tcp_domains');
			hidden(s, 'udp', 'udp_sip_uris');
			hidden(s, 'injection', 'payloads_tcp_active');
			hidden(s, 'injection', 'payloads_udp_active');

			var oHostPreset = s.taboption('tcp', form.DummyValue, '_tcp_domain_presets', '常用域名预设');
			oHostPreset.depends('tcp_payload', 'http'); oHostPreset.depends('tcp_payload', 'tls'); oHostPreset.depends('tcp_payload', 'https');
			oHostPreset.cfgvalue = function() { return ''; };
			oHostPreset.renderWidget = function() {
				var selWrap = E('span', { 'id': 'ff-domain-preset-select-wrap' }, [self.buildDomainPresetSelect()]);
				var nameInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '新预设名称（可选）', 'style': 'max-width:13em;margin-right:0.4em' });
				var hostInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '手动输入新域名', 'style': 'max-width:15em;margin-right:0.4em' });
				return E('div', {}, [
					E('div', { 'style': 'margin-bottom:0.5em' }, [
						selWrap, ' ',
						E('button', {
							'type': 'button', 'class': 'cbi-button cbi-button-apply',
							'title': '把当前选中的域名加入下方轮换列表（不会覆盖其它域名）',
							'click': function() {
								var sel = document.getElementById('ff-domain-preset-sel');
								if (!sel || !sel.value) return;
								self.addRotationDomain(sel.value);
							}
						}, ['填入伪装域名']), ' ',
						E('button', {
							'type': 'button', 'class': 'cbi-button cbi-button-reset',
							'click': function() {
								var sel = document.getElementById('ff-domain-preset-sel');
								if (!sel || !sel.value) return;
								presetsSave('domain', '', sel.value, '', 'delete').then(function(res) {
									if (!res.ok) throw new Error(res.message);
									ui.addNotification(null, E('p', {}, [res.message]), 'info');
									return self.refreshMeta();
								}).catch(self.reportError);
							}
						}, ['删除选中预设'])
					]),
					E('div', {}, [
						nameInp, hostInp,
						E('button', {
							'type': 'button', 'class': 'cbi-button cbi-button-add',
							'click': function() {
								var h = hostInp.value.trim() || self.readList('tcp_domains')[0] || '';
								var n = nameInp.value.trim() || h;
								presetsSave('domain', n, h, '', 'add').then(function(res) {
									if (!res.ok) throw new Error(res.message);
									hostInp.value = ''; nameInp.value = '';
									ui.addNotification(null, E('p', {}, [res.message]), 'info');
									return self.refreshMeta();
								}).catch(self.reportError);
							}
						}, ['加入常用域名预设'])
					])
				]);
			};

			var oRotation = s.taboption('tcp', form.DummyValue, '_tcp_domain_rotation', '域名轮换列表（HTTP/HTTPS）');
			oRotation.depends('tcp_payload', 'http'); oRotation.depends('tcp_payload', 'tls'); oRotation.depends('tcp_payload', 'https');
			oRotation.cfgvalue = function() { return ''; };
			oRotation.renderWidget = function() {
				return E('div', { 'id': 'ff-domain-rotation', 'class': 'cbi-section' }, [self.renderDomainRotation()]);
			};

			var oCap = s.taboption('tcp', form.DummyValue, '_tcp_capture', '域名测试与抓取二进制载荷');
			oCap.depends('tcp_payload', 'custom');
			oCap.cfgvalue = function() { return ''; };
			oCap.renderWidget = function() {
				var capHost = E('input', {
					'type': 'text', 'class': 'cbi-input-text',
					'value': self.readList('tcp_domains')[0] || 'www.example.com',
					'placeholder': '目标域名或 URL（如 speedtest.189.cn）', 'style': 'max-width:19em;margin-right:0.4em'
				});
				var capPort = E('input', {
					'type': 'number', 'class': 'cbi-input-text', 'value': '443',
					'min': '1', 'max': '65535', 'style': 'max-width:6.5em;margin-right:0.4em'
				});
				return E('div', {}, [
					capHost, capPort,
					E('button', {
						'type': 'button', 'class': 'cbi-button cbi-button-action',
						'click': function() {
							var h = capHost.value.trim();
							var p = parseInt(capPort.value, 10) || 443;
							payloadCapture(h, p).then(function(res) {
								if (!res.ok) throw new Error(res.message);
								ui.addNotification(null, E('p', {}, [res.message]), 'info');
								return self.refreshMeta();
							}).catch(self.reportError);
						}
					}, ['测试并抓取二进制载荷'])
				]);
			};

			var oPayloadsDir = value(s, 'tcp', 'payloads_directory', '载荷文件目录（TCP/UDP 共用）',
				'载荷文件存放目录。目录下测到/生成的 *.bin 会显示在下方列表；只有勾选“激活”的才会加入轮换队列。');
			oPayloadsDir.depends('tcp_payload', 'custom');
			var oTList = s.taboption('tcp', form.DummyValue, '_tcp_payload_list', '轮换载荷池（TCP）');
			oTList.depends('tcp_payload', 'custom');
			oTList.cfgvalue = function() { return ''; };
			oTList.renderWidget = function() {
				return E('div', { 'id': 'ff-payload-list-tcp' }, [self.renderPayloadList('tcp')]);
			};

			select(s, 'tcp', 'tcp_tfo', 'TCP Fast Open', [['strip-syn', '首个 SYN 的 kind 34 替换为 NOP'], ['preserve', '保留 TFO']]);
			value(s, 'tcp', 'tcp_max_batches', '每次握手最多批数', '范围 1–32；握手重传的注入批次间隔至少 200 ms。');
			flag(s, 'udp', 'udp_enabled', '启用 UDP');
			select(s, 'udp', 'udp_trigger', '触发方向', [['egress', '仅出站'], ['both', '双向']],
				'双向模式只有在该流出现本地出站报文后，入站包才会触发向外发假包。');
			var oUdpPayload = select(s, 'udp', 'udp_payload', '载荷类型', [['sip', 'SIP'], ['custom', '二进制载荷文件']]);
			oUdpPayload.onchange = function() { self.repaintPayloadLists(); };

			var oSipPreset = s.taboption('udp', form.DummyValue, '_udp_sip_presets', '常用 SIP URI 预设');
			oSipPreset.depends('udp_payload', 'sip');
			oSipPreset.cfgvalue = function() { return ''; };
			oSipPreset.renderWidget = function() {
				var selWrap = E('span', { 'id': 'ff-sip-preset-select-wrap' }, [self.buildSipPresetSelect()]);
				var sipInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '输入新的 sip:user@host', 'style': 'max-width:20em;margin-right:0.4em' });
				return E('div', {}, [
					E('div', { 'style': 'margin-bottom:0.5em' }, [
						selWrap, ' ',
						E('button', {
							'type': 'button', 'class': 'cbi-button cbi-button-apply',
							'title': '把当前选中的 SIP URI 加入下方轮换列表（不会覆盖其它 URI）',
							'click': function() {
								var sel = document.getElementById('ff-sip-preset-sel');
								if (!sel || !sel.value) return;
								self.addRotationSip(sel.value);
							}
						}, ['填入 SIP URI']), ' ',
						E('button', {
							'type': 'button', 'class': 'cbi-button cbi-button-reset',
							'click': function() {
								var sel = document.getElementById('ff-sip-preset-sel');
								if (!sel || !sel.value) return;
								presetsSave('sip', '', '', sel.value, 'delete').then(function(res) {
									if (!res.ok) throw new Error(res.message);
									ui.addNotification(null, E('p', {}, [res.message]), 'info');
									return self.refreshMeta();
								}).catch(self.reportError);
							}
						}, ['删除选中预设'])
					]),
					E('div', {}, [
						sipInp,
						E('button', {
							'type': 'button', 'class': 'cbi-button cbi-button-add',
							'click': function() {
								var u = sipInp.value.trim() || self.readList('udp_sip_uris')[0] || '';
								presetsSave('sip', '', '', u, 'add').then(function(res) {
									if (!res.ok) throw new Error(res.message);
									sipInp.value = '';
									ui.addNotification(null, E('p', {}, [res.message]), 'info');
									return self.refreshMeta();
								}).catch(self.reportError);
							}
						}, ['加入 SIP 预设'])
					])
				]);
			};

			var oSipRotation = s.taboption('udp', form.DummyValue, '_udp_sip_rotation', 'SIP URI 轮换列表');
			oSipRotation.depends('udp_payload', 'sip');
			oSipRotation.cfgvalue = function() { return ''; };
			oSipRotation.renderWidget = function() {
				return E('div', { 'id': 'ff-sip-rotation', 'class': 'cbi-section' }, [self.renderSipRotation()]);
			};

			var oMock = s.taboption('udp', form.DummyValue, '_udp_mock', '模拟生成 UDP 二进制载荷');
			oMock.depends('udp_payload', 'custom');
			oMock.cfgvalue = function() { return ''; };
			oMock.renderWidget = function() {
				var kindSel = E('select', {
					'class': 'cbi-input-select', 'id': 'ff-udp-mock-kind',
					'style': 'max-width:14em;margin-right:0.4em'
				}, [
					E('option', { 'value': 'quic' }, ['QUIC (默认 1150B)']),
					E('option', { 'value': 'stun' }, ['STUN (默认 28B)'])
				]);
				var sizeInp = E('input', {
					'type': 'number', 'class': 'cbi-input-text', 'id': 'ff-udp-mock-size',
					'value': '1150', 'min': '45', 'max': '1200',
					'placeholder': '字节数（QUIC 45–88 或 90–1200）', 'style': 'max-width:12em;margin-right:0.4em'
				});
				kindSel.addEventListener('change', function() {
					if (kindSel.value === 'stun') {
						sizeInp.min = '20'; sizeInp.step = '4'; sizeInp.value = '28';
						sizeInp.placeholder = '字节数（STUN 20–1200 且为 4 的倍数）';
					} else {
						sizeInp.min = '45'; sizeInp.step = '1'; sizeInp.value = '1150';
						sizeInp.placeholder = '字节数（QUIC 45–88 或 90–1200）';
					}
				});
				return E('div', {}, [
					kindSel, sizeInp,
					E('button', {
						'type': 'button', 'class': 'cbi-button cbi-button-action',
						'click': function() {
							var k = kindSel.value || 'quic';
							var sz = parseInt(sizeInp.value, 10) || (k === 'stun' ? 28 : 1150);
							payloadMock(k, sz).then(function(res) {
								if (!res.ok) throw new Error(res.message);
								ui.addNotification(null, E('p', {}, [res.message]), 'info');
								return self.refreshMeta();
							}).catch(self.reportError);
						}
					}, ['生成 UDP 二进制载荷']),
					E('div', { 'style': 'font-size:0.9em;color:#666;margin-top:0.3em' }, [
						'每次生成都会重新随机化合法结构字段（QUIC：长度/连接 ID/包号/密文；STUN：事务 ID/属性值）；',
						'同类型同长度载荷已存在时自动编号（_2、_3…），不会覆盖旧文件。'
					])
				]);
			};

			var oUList = s.taboption('udp', form.DummyValue, '_udp_payload_list', '轮换载荷池（UDP）');
			oUList.depends('udp_payload', 'custom');
			oUList.cfgvalue = function() { return ''; };
			oUList.renderWidget = function() {
				return E('div', { 'id': 'ff-payload-list-udp' }, [self.renderPayloadList('udp')]);
			};

			value(s, 'udp', 'udp_initial_packets', '初期报文数', '双向共享计数，范围 1–32。支持的 UDP 分片仅首片计数，后续片原样放行。');
			value(s, 'udp', 'udp_idle_timeout_seconds', '空闲重置时间（秒）', '该流空闲超过此时间后，重新获得初期注入窗口。');
			value(s, 'injection', 'injection_ttl', 'TTL / Hop Limit');
			value(s, 'injection', 'injection_repeat', '每批副本数');
			flag(s, 'injection', 'injection_estimate_hops', '估计对端跳数');
			value(s, 'injection', 'injection_dynamic_percent', '动态跳数比例（%）', '0 表示使用固定 TTL；启用跳数估计后才有意义。');
			value(s, 'injection', 'injection_max_packets_per_second', '每接口每秒假包上限');
			value(s, 'injection', 'injection_burst', '突发额度', '不能小于每批副本数。');
			flag(s, 'injection', 'injection_allow_private', '允许私网对端', '用于内网实验；默认关闭。');
			value(s, 'injection', 'injection_manual_remote_ttl', '手工对端 TTL',
				'仅单向可见（无法观察入站包）时填写 1–255；0 表示只用被动观察。P0-3。');
			select(s, 'injection', 'filter_mode', '过滤模式',
				[['off', '关闭（全部注入）'], ['allow', '仅注入下列端口'], ['deny', '排除下列端口']],
				'P1-4：用端口范围控制注入目标，避免影响 DNS/SSH 等流量。');
			var oRanges = value(s, 'injection', 'filter_ranges', '过滤端口',
				'仅过滤模式为白名单/黑名单时生效。格式：英文逗号分隔，每项为单个端口或“起始-结束”端口范围；各项两端空格会自动去除，端口范围 1–65535，最多 16 项。示例：80, 443, 1000-4443');
			oRanges.depends('filter_mode', 'allow');
			oRanges.depends('filter_mode', 'deny');
			oRanges.rmempty = true;
			oRanges.validate = function(section, v) {
				v = String(v || '').trim();
				if (!v) return true;
				var parts = v.split(',').map(function(x) { return x.trim(); });
				if (parts.length > 16) return '过滤端口最多 16 项，请合并连续端口或精简规则。';
				for (var i = 0; i < parts.length; i++) {
					var p = parts[i];
					if (!/^\d{1,5}(-\d{1,5})?$/.test(p))
						return '过滤端口项无效：' + (p || '（空项）') + '；示例：80, 443, 1000-4443';
					var ab = p.split('-'), a = +ab[0], b = ab.length > 1 ? +ab[1] : a;
					if (a < 1 || a > 65535 || b < 1 || b > 65535 || b < a)
						return '过滤端口范围无效：' + p + '（端口需在 1–65535，且起始端口不大于结束端口）。';
				}
				return true;
			};
			value(s, 'runtime', 'runtime_tcp_entries', 'TCP 流表容量');
			value(s, 'runtime', 'runtime_udp_entries', 'UDP 流表容量');
			value(s, 'runtime', 'runtime_lease_seconds', '租约时间（秒）', '守护进程每 2 秒刷新。停止刷新且租约过期后停止注入。');

			var interfaces = m.section(form.TableSection, 'interface', '监听接口',
				'最多 8 个。光猫侧物理口 eth1 选 PPPoE；逻辑 pppoe-wan 选 L3。同一实例不能混用这两种路径。');
			interfaces.anonymous = true; interfaces.addremove = true; interfaces.sortable = true;
			var oIfName = interfaces.option(form.Value, 'name', '设备名称');
			oIfName.rmempty = false;
			oIfName.validate = function(section, v) { return /^[A-Za-z0-9_.:-]{1,15}$/.test(v) || '请输入有效的设备名称。'; };
			var allowedRe = /^(br-|eth|pppoe-|tailscale|wireguard|wg|wlan|enp|ens)/;
			var blockedRe = /^(lo|ff[0-9a-f]+(l2|l3)$)/;
			decode(data.devices, []).forEach(function(d) {
				if (!d || !d.ifname) return;
				if (blockedRe.test(d.ifname) || !allowedRe.test(d.ifname)) return;
				oIfName.value(d.ifname, d.ifname + (d.operstate ? ' (' + d.operstate + ')' : ''));
			});
			var oIfMode = interfaces.option(form.ListValue, 'mode', '模式');
			oIfMode.rmempty = false;
			oIfMode.default = 'pppoe';
			oIfMode.value('pppoe', '物理 PPPoE');
			oIfMode.value('ethernet', '普通以太网');
			oIfMode.value('l3', 'L3 / 逻辑 PPP 接口');

		m.children.forEach(function(section) {
			section.children.forEach(function(option) { option.forcewrite = true; });
		});

		this.statusNode = E('div', { 'class': 'cbi-section', 'id': 'fakeflow-status' });
		this.logsNode = E('pre', { 'id': 'fakeflow-logs', 'style': 'max-height:22em;overflow:auto;white-space:pre-wrap' });
		this.paintStatus(data);

		var button = function(label, handler, id) {
			return E('button', { 'class': 'cbi-button cbi-button-action', 'id': id,
				'disabled': m.readonly || null, 'click': ui.createHandlerFn(this, handler) }, [label]);
		}.bind(this);

		var toolbar = E('div', { 'class': 'cbi-section' }, [
			E('p', {}, ['以下操作使用已保存配置，不会应用表单里尚未保存的修改。']),
			button('启动', function() { return this.control('start'); }, 'ff-start'), ' ',
			button('临时停止', function() { return this.control('stop'); }, 'ff-stop'), ' ',
			button('重启', function() { return this.control('restart'); }, 'ff-restart'), ' ',
			button('校验当前表单', this.check, 'ff-validate'), ' ',
			button('预览配置', this.preview, 'ff-preview')
		]);

		poll.add(function() {
			return status().then(this.paintStatus.bind(this)).catch(function() {
				this.statusNode.replaceChildren(E('p', {}, ['暂时无法获取状态，等待重试……']));
			}.bind(this));
		}.bind(this), 5);

		return m.render().then(function(formNode) {
			self.repaintDynamicWidgets();

			return E('div', {}, [this.statusNode, toolbar, formNode,
				E('p', {}, ['表单保存直接写入 UCI 配置 /etc/config/fakeflow；上次配置备份在 /etc/config/fakeflow.luci-backup。']),
				E('details', { 'class': 'cbi-section' }, [E('summary', {}, ['运行日志（最近 60 行）']), this.logsNode])]);
		}.bind(this));
	},

	buildDomainPresetSelect: function() {
		return E('select', { 'class': 'cbi-input-select', 'id': 'ff-domain-preset-sel', 'style': 'max-width:26em;margin-right:0.5em' },
			(this.presets.domains || []).map(function(d) {
				return E('option', { 'value': d.host }, [d.name + ' (' + d.host + ')']);
			}));
	},

	buildSipPresetSelect: function() {
		return E('select', { 'class': 'cbi-input-select', 'id': 'ff-sip-preset-sel', 'style': 'max-width:26em;margin-right:0.5em' },
			(this.presets.sip_uris || []).map(function(u) {
				return E('option', { 'value': u }, [u]);
			}));
	},

	getFieldValue: function(sec, key) {
		var opt = this.map ? this.map.lookupOption(key, sec) : null;
		if (opt && opt.length) {
			var v = opt[0].formvalue(sec);
			if (v !== undefined && v !== null) return String(v);
		}
		if (opt && opt.length) {
			var el = document.getElementById(opt[0].cbid(sec));
			if (el) return String(el.value || '');
		}
		if (this.initialModel && this.initialModel[sec] && this.initialModel[sec][key] !== undefined) {
			return String(this.initialModel[sec][key]);
		}
		return '';
	},

	setFieldValue: function(sec, key, val) {
		var opt = this.map.lookupOption(key, sec);
		if (!opt || !opt.length) return;
		var el = document.getElementById(opt[0].cbid(sec));
		if (el) {
			el.value = val;
			el.dispatchEvent(new Event('change', { bubbles: true }));
		}
	},

	readList: function(key) {
		var v = this.getFieldValue('settings', key) || '';
		return v.split(',').map(function(s) { return s.trim(); }).filter(function(s) { return s.length > 0; });
	},
	writeList: function(key, arr) {
		this.setFieldValue('settings', key, arr.join(','));
	},
	addRotationDomain: function(domain) {
		domain = String(domain || '').trim();
		if (!/^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(domain)) {
			ui.addNotification(null, E('p', {}, ['域名格式无效：' + domain]), 'danger');
			return;
		}
		var arr = this.readList('tcp_domains');
		if (arr.indexOf(domain) < 0) {
			if (arr.length >= 16) {
				ui.addNotification(null, E('p', {}, ['域名轮换列表最多 16 项；请先删除一些。']), 'danger');
				return;
			}
			arr.push(domain);
			this.writeList('tcp_domains', arr);
		}
		this.repaintDomainRotation();
		ui.addNotification(null, E('p', {}, ['已加入域名轮换列表：' + domain + '（当前共 ' + arr.length + ' 项）']), 'info');
	},
	removeRotationDomain: function(domain) {
		var arr = this.readList('tcp_domains').filter(function(d) { return d !== domain; });
		this.writeList('tcp_domains', arr);
		this.repaintDomainRotation();
	},
	addRotationSip: function(uri) {
		uri = String(uri || '').trim();
		if (!/^sip:[^\s@"'\\$]+@[^\s@"'\\$]+$/.test(uri)) {
			ui.addNotification(null, E('p', {}, ['SIP URI 格式无效：' + uri]), 'danger');
			return;
		}
		var arr = this.readList('udp_sip_uris');
		if (arr.indexOf(uri) < 0) {
			if (arr.length >= 16) {
				ui.addNotification(null, E('p', {}, ['SIP URI 轮换列表最多 16 项；请先删除一些。']), 'danger');
				return;
			}
			arr.push(uri);
			this.writeList('udp_sip_uris', arr);
		}
		this.repaintSipRotation();
		ui.addNotification(null, E('p', {}, ['已加入 SIP URI 轮换列表：' + uri + '（当前共 ' + arr.length + ' 项）']), 'info');
	},
	removeRotationSip: function(uri) {
		var arr = this.readList('udp_sip_uris').filter(function(u) { return u !== uri; });
		this.writeList('udp_sip_uris', arr);
		this.repaintSipRotation();
	},
	togglePayloadActive: function(proto, name, checked) {
		var key = proto === 'tcp' ? 'payloads_tcp_active' : 'payloads_udp_active';
		var arr = this.readList(key);
		var idx = arr.indexOf(name);
		if (checked && idx < 0) arr.push(name);
		if (!checked && idx >= 0) arr.splice(idx, 1);
		this.writeList(key, arr);
		this.repaintPayloadLists();
	},
	renderDomainRotation: function() {
		var self = this;
		var arr = this.readList('tcp_domains');
		var list = arr.length
			? E('div', { 'style': 'margin:0.4em 0' }, arr.map(function(d, i) {
				return E('span', {
					'style': 'display:inline-block;margin:2px 0.4em 2px 0;padding:3px 8px;border-radius:3px;background:#e3f2fd;color:#0d47a1;font-size:12px;'
				}, [
					String(i + 1) + '. ' + d, ' ',
					E('button', {
						'type': 'button', 'class': 'cbi-button cbi-button-reset',
						'style': 'padding:0 5px;margin-left:4px', 'title': '从轮换列表移除',
						'click': function() { self.removeRotationDomain(d); }
					}, ['×'])
				]);
			}))
			: E('p', { 'style': 'color:#666;margin:0.4em 0' }, ['列表为空：HTTP/HTTPS 至少需要一个伪装域名，请点上方“填入伪装域名”或在此加入；只需一个域名时加入一条即可。']);
		var inp = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'id': 'ff-rotation-domain-input',
			'placeholder': '如 speedtest.189.cn', 'style': 'max-width:18em;margin-right:0.4em'
		});
		return E('div', {}, [
			E('p', { 'style': 'font-size:0.9em;color:#444' },
				['HTTP/HTTPS 载荷会为列表中的每个域名生成一个独立伪装载荷并自动轮换；点上方“填入伪装域名”或在此手动加入。若只需单一伪装域名，列表中加入一个域名即可。']),
			list,
			E('div', {}, [
				inp,
				E('button', {
					'type': 'button', 'class': 'cbi-button cbi-button-add',
					'click': function() {
						var v = inp.value.trim();
						if (!v) return;
						self.addRotationDomain(v);
						inp.value = '';
					}
				}, ['加入轮换列表']), ' ',
				E('button', {
					'type': 'button', 'class': 'cbi-button cbi-button-reset',
					'click': function() {
						self.writeList('tcp_domains', []);
						self.repaintDomainRotation();
						ui.addNotification(null, E('p', {}, ['已清空域名轮换列表，将回退到单一默认域名。']), 'info');
					}
				}, ['清空列表'])
			])
		]);
	},
	renderSipRotation: function() {
		var self = this;
		var arr = this.readList('udp_sip_uris');
		var list = arr.length
			? E('div', { 'style': 'margin:0.4em 0' }, arr.map(function(u, i) {
				return E('span', {
					'style': 'display:inline-block;margin:2px 0.4em 2px 0;padding:3px 8px;border-radius:3px;background:#e8f5e9;color:#1b5e20;font-size:12px;'
				}, [
					String(i + 1) + '. ' + u, ' ',
					E('button', {
						'type': 'button', 'class': 'cbi-button cbi-button-reset',
						'style': 'padding:0 5px;margin-left:4px', 'title': '从轮换列表移除',
						'click': function() { self.removeRotationSip(u); }
					}, ['×'])
				]);
			}))
			: E('p', { 'style': 'color:#666;margin:0.4em 0' }, ['列表为空：SIP 至少需要一个伪装 SIP URI，请点上方“填入 SIP URI”或在此加入；只需一个 SIP URI 时加入一条即可。']);
		var inp = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'id': 'ff-rotation-sip-input',
			'placeholder': '如 sip:742918365@voip.qq.com', 'style': 'max-width:24em;margin-right:0.4em'
		});
		return E('div', {}, [
			E('p', { 'style': 'font-size:0.9em;color:#444' },
				['SIP 载荷会为列表中的每个 URI 生成一个独立伪装载荷并自动轮换；点上方“填入 SIP URI”或在此手动加入。若只需单一伪装 SIP URI，列表中加入一个 URI 即可。']),
			list,
			E('div', {}, [
				inp,
				E('button', {
					'type': 'button', 'class': 'cbi-button cbi-button-add',
					'click': function() {
						var v = inp.value.trim();
						if (!v) return;
						self.addRotationSip(v);
						inp.value = '';
					}
				}, ['加入轮换列表']), ' ',
				E('button', {
					'type': 'button', 'class': 'cbi-button cbi-button-reset',
					'click': function() {
						self.writeList('udp_sip_uris', []);
						self.repaintSipRotation();
						ui.addNotification(null, E('p', {}, ['已清空 SIP URI 轮换列表，将回退到单一默认 SIP URI。']), 'info');
					}
				}, ['清空列表'])
			])
		]);
	},
	renderPayloadUploader: function(proto) {
		var self = this;
		var fileInp = E('input', {
			'type': 'file', 'accept': '.bin,application/octet-stream',
			'class': 'cbi-input-file', 'style': 'max-width:22em;margin-right:0.4em'
		});
		var btn = E('button', {
			'type': 'button', 'class': 'cbi-button cbi-button-action',
			'click': function() {
				var f = fileInp.files && fileInp.files[0];
				if (!f) {
					ui.addNotification(null, E('p', {}, ['请先选择本地二进制载荷文件。']), 'warning');
					return;
				}
				if (!/\.bin$/i.test(f.name)) {
					ui.addNotification(null, E('p', {}, ['仅支持 .bin 载荷文件。']), 'warning');
					return;
				}
				if (f.size < 1 || f.size > 1200) {
					ui.addNotification(null, E('p', {}, ['载荷文件大小必须在 1–1200 字节之间（当前 ' + f.size + ' 字节）。']), 'warning');
					return;
				}
				btn.disabled = true;
				var reader = new FileReader();
				reader.onerror = function() {
					btn.disabled = false;
					ui.addNotification(null, E('p', {}, ['读取本地文件失败。']), 'danger');
				};
				reader.onload = function() {
					var result = String(reader.result || ''), idx = result.indexOf(',');
					var b64 = idx >= 0 ? result.slice(idx + 1) : result;
					payloadUpload(proto, f.name, b64).then(function(res) {
						if (!res.ok) throw new Error(res.message);
						btn.disabled = false;
						fileInp.value = '';
						ui.addNotification(null, E('p', {}, [res.message]), 'info');
						return self.refreshMeta();
					}).catch(function(err) {
						btn.disabled = false;
						self.reportError(err);
					});
				};
				reader.readAsDataURL(f);
			}
		}, ['上传并校验']);
		return E('div', { 'style': 'margin:0.4em 0 0.6em' }, [
			E('div', { 'style': 'font-size:0.9em;color:#444;margin-bottom:0.3em' }, [
				(proto === 'tcp' ? '上传 TCP' : '上传 UDP') + ' 二进制载荷（.bin，1–1200 字节）；校验通过后保存到载荷目录并自动加入本列表。'
			]),
			fileInp, ' ', btn
		]);
	},

	renderPayloadList: function(proto) {
		var self = this;
		var activeKey = proto === 'tcp' ? 'payloads_tcp_active' : 'payloads_udp_active';
		var activeArr = this.readList(activeKey);
		var activeSet = {};
		activeArr.forEach(function(n) { activeSet[n] = true; });

		var list = (this.payloads || []).filter(function(item) {
			var isUdp = item.name.indexOf('udp-') === 0 || item.name.indexOf('preset_quic_') === 0 || item.name.indexOf('preset_stun_') === 0 || item.kind === 'QUIC Initial' || item.kind === 'STUN Binding';
			return proto === 'udp' ? isUdp : !isUdp;
		});
		var intro = E('div', { 'style': 'color:#444;font-size:0.9em;margin:0 0 0.6em' }, [
			E('p', {}, ['勾选“激活”的载荷才会加入轮换队列并自动轮换；未勾选的即使留在列表里也不会被注入使用。']),
			E('p', {}, ['HTTP/HTTPS 的伪装域名另由上方“域名轮换列表”控制，SIP 的伪装 URI 由“SIP URI 轮换列表”控制，二者与激活载荷叠加后一起轮换。'])
		]);
		var uploader = this.renderPayloadUploader(proto);
		if (!list.length) {
			return E('div', {}, [intro, uploader, E('p', { 'style': 'color:#666' }, ['当前暂无已生成的二进制载荷文件；可上传、抓取或模拟生成，并在列表中勾选“激活”加入轮换。'])]);
		}

		var kindBadge = function(kind) {
			var label = kind || '自定义二进制';
			var bg = '#607d8b';
			if (label.indexOf('TLS') === 0) bg = '#1565c0';
			else if (label.indexOf('HTTP') === 0) bg = '#00838f';
			else if (label.indexOf('QUIC') === 0) bg = '#6a1b9a';
			else if (label.indexOf('STUN') === 0) bg = '#ef6c00';
			return E('span', {
				'style': 'display:inline-block;padding:1px 7px;border-radius:3px;font-size:11px;font-weight:bold;color:#fff;background:' + bg + ';'
			}, [label]);
		};

		var rows = [
			E('tr', { 'class': 'tr' }, [
				E('th', { 'class': 'th' }, ['激活']),
				E('th', { 'class': 'th' }, ['文件名']),
				E('th', { 'class': 'th' }, ['类型']),
				E('th', { 'class': 'th' }, ['目标端口']),
				E('th', { 'class': 'th' }, ['大小']),
				E('th', { 'class': 'th' }, ['操作'])
			])
		];
		rows = rows.concat(list.map(function(item) {
			var isOn = !!activeSet[item.name];
			var port = '任意';
			if (item.kind === 'TLS' || item.kind === 'HTTP' || item.kind === 'QUIC Initial' || String(item.kind).indexOf('TLS') === 0 || String(item.kind).indexOf('HTTP') === 0) port = '443';
			else if (String(item.kind).indexOf('SIP') >= 0 || String(item.kind).indexOf('sip') >= 0) port = '5060';
			else if (String(item.kind).indexOf('STUN') >= 0 || String(item.kind).indexOf('stun') >= 0) port = '3478';

			return E('tr', {
				'class': 'tr',
				'style': isOn ? 'background:#f1f8e9;' : null
			}, [
				E('td', { 'class': 'td' }, [
					E('input', {
						'type': 'checkbox', 'checked': isOn ? 'checked' : null,
						'title': isOn ? '已加入轮换队列' : '点击加入轮换队列',
						'change': function() { self.togglePayloadActive(proto, item.name, this.checked); }
					}), ' ',
					E('span', {
						'style': 'font-size:11px;color:' + (isOn ? '#2e7d32' : '#888') + ';'
					}, [isOn ? '已激活' : '未激活'])
				]),
				E('td', { 'class': 'td' }, [E('span', { 'style': isOn ? 'font-weight:bold;' : null }, [item.name])]),
				E('td', { 'class': 'td' }, [kindBadge(item.kind)]),
				E('td', { 'class': 'td' }, [port]),
				E('td', { 'class': 'td' }, [String(item.size) + ' B']),
				E('td', { 'class': 'td' }, [
					E('button', {
						'type': 'button', 'class': 'cbi-button cbi-button-reset',
						'click': function() {
							payloadDelete(item.name).then(function(res) {
								if (!res.ok) throw new Error(res.message);
								ui.addNotification(null, E('p', {}, [res.message]), 'info');
								return self.refreshMeta();
							}).catch(self.reportError);
						}
					}, ['删除'])
				])
			]);
		}));
		return E('div', {}, [intro, uploader, E('table', { 'class': 'table' }, rows)]);
	},

	repaintPayloadLists: function() {
		var self = this;
		['tcp', 'udp'].forEach(function(proto) {
			var wrap = document.getElementById('ff-payload-list-' + proto);
			if (wrap) wrap.replaceChildren(self.renderPayloadList(proto));
		});
	},

	refreshMeta: function() {
		var self = this;
		return get().then(function(d) {
			if (!d || !d.ok) return;
			self.revision = d.revision;
			self.presets = decode(d.presets, { domains: [], sip_uris: [] });
			self.payloads = decode(d.payloads, []);
			self.paintStatus(d);
			self.repaintDynamicWidgets();
		});
	},

	repaintDomainRotation: function() {
		var box = document.getElementById('ff-domain-rotation');
		if (box) box.replaceChildren(this.renderDomainRotation());
	},

	repaintSipRotation: function() {
		var box = document.getElementById('ff-sip-rotation');
		if (box) box.replaceChildren(this.renderSipRotation());
	},

	repaintDynamicWidgets: function() {
		var domBox = document.getElementById('ff-domain-preset-select-wrap');
		if (domBox) domBox.replaceChildren(this.buildDomainPresetSelect());

		var sipBox = document.getElementById('ff-sip-preset-select-wrap');
		if (sipBox) sipBox.replaceChildren(this.buildSipPresetSelect());

		this.repaintDomainRotation();
		this.repaintSipRotation();
		this.repaintPayloadLists();
	},

	paintStatus: function(data) {
		var state = decode(data.status, {}), stats = decode(data.stats, {});
		var expanded = this.statusNode.querySelector('details[open]') !== null;
		var text = state.running ? (data.managed ? '运行中 · procd 托管' : '运行中 · 手动实例') : '已停止';
		var cards = [['fake_submit_ok', '假包提交成功'], ['tcp_synack_eligible', 'TCP 可注入握手'],
			['udp_early_seen', 'UDP 初期报文'], ['builder_failed', '假包构造失败'],
			['skip_port', '端口过滤跳过'], ['slot_miss', '载荷槽缺失']];
		var slotLine = function(key, label) {
			var arr = stats[key];
			if (!Array.isArray(arr)) return '';
			return label + '：[' + arr.map(function(n) { return String(n); }).join(', ') + ']　';
		};
		var slotSummary = slotLine('tcp_slots', 'TCP 槽分布') + slotLine('udp_slots', 'UDP 槽分布');
		this.statusNode.replaceChildren(E('h3', {}, [text]),
			E('p', {}, ['配置世代：' + (state.generation == null ? '—' : state.generation) + '；开机启动：' + (data.autostart ? '是' : '否')]),
			slotSummary ? E('p', { 'style': 'font-size:0.9em;color:#555' }, [slotSummary]) : null,
			E('div', { 'style': 'display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:1em' }, cards.map(function(c) {
				return E('div', {}, [E('strong', { 'style': 'font-size:1.5em' }, [stats[c[0]] == null ? '—' : String(stats[c[0]])]), E('div', {}, [c[1]])]);
			})), E('details', { 'open': expanded ? '' : null }, [E('summary', {}, ['全部计数器']),
				E('table', { 'class': 'table' }, Object.keys(stats).map(function(k) {
					return E('tr', { 'class': 'tr' }, [E('td', { 'class': 'td' }, [k]), E('td', { 'class': 'td' }, [String(stats[k])])]);
				}))]));
		this.logsNode.textContent = data.logs || '暂无日志。';
	},

	candidate: function() {
		this.map.checkDepends();
		return this.map.parse().then(function() {
			var settings = this.map.data.get('json', 'settings');
			return { config: config.serialize(settings, this.map.data.sections('json', 'interface')),
				enabled: settings.service_enabled === '1', autostart: settings.autostart === '1' };
		}.bind(this));
	},

	result: function(result) {
		if (result.saved && result.revision) this.revision = result.revision;
		if (!result.ok) throw new Error(result.message || '操作失败。');
		ui.addNotification(null, E('p', {}, [result.message]), 'info');
		return status().then(this.paintStatus.bind(this));
	},

	reportError: function(e) { ui.addNotification(null, E('p', {}, [e.message]), 'danger'); },
	control: function(name) { return action(name).then(this.result.bind(this)).catch(this.reportError); },
	check: function() { return this.candidate().then(function(c) { return validate(c.config); }).then(this.result.bind(this)).catch(this.reportError); },
	preview: function() {
		return this.candidate().then(function(c) {
			var text;
			try { text = JSON.stringify(JSON.parse(c.config), null, 2); } catch (_) { text = c.config; }
			ui.showModal('配置预览', [E('pre', { 'style': 'max-height:60vh;overflow:auto' }, [text]),
				E('div', { 'class': 'right' }, [E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, ['关闭'])])]);
		}).catch(this.reportError);
	},
	persist: function(apply) {
		return this.candidate().then(function(c) {
			return save(c.config, this.revision, c.enabled, c.autostart, apply);
		}.bind(this)).then(this.result.bind(this)).catch(this.reportError);
	},
	handleSave: function() { return this.persist(false); },
	handleSaveApply: function() { return this.persist(true); },
	handleReset: function() { window.location.reload(); }
});
