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

return view.extend({
	load: function() { return get(); },
	render: function(data) {
		if (!data.ok) throw new Error(data.message || '无法读取 FakeFlow 配置。');
		var self = this;
		this.revision = data.revision;
		this.presets = decode(data.presets, { domains: [], sip_uris: [] });
		this.payloads = decode(data.payloads, []);

		var model, parseError;
		try { model = config.parse(data.config); }
		catch (e) { parseError = e.message; model = { settings: { raw: data.config } }; }
		this.rawMode = !!parseError;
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

		if (parseError) {
			s.tab('raw', 'TOML 编辑');
			var raw = s.taboption('raw', form.TextValue, 'raw', '修复配置', parseError);
			raw.rows = 28; raw.rmempty = false;
		} else {
			s.tab('tcp', 'TCP'); s.tab('udp', 'UDP'); s.tab('injection', '注入'); s.tab('runtime', '运行参数');

			flag(s, 'tcp', 'tcp_enabled', '启用 TCP');
			select(s, 'tcp', 'tcp_directions', '触发方向', [
				['both', '主动和被动连接'], ['active', '主动连接'], ['passive', '被动连接']]);
			var oTcpPayload = select(s, 'tcp', 'tcp_payload', '载荷类型', [['http', 'HTTP'], ['tls', 'TLS'], ['custom', '自定义文件']]);
			oTcpPayload.onchange = function() { self.repaintPayloadLists(); };

			var oHost = value(s, 'tcp', 'tcp_hostname', '伪装域名', '可直接手动输入域名，或从下方常用域名模板一键填入。');
			oHost.depends('tcp_payload', 'http'); oHost.depends('tcp_payload', 'tls');

			var oHostPreset = s.taboption('tcp', form.DummyValue, '_tcp_domain_presets', '常用域名预设');
			oHostPreset.depends('tcp_payload', 'http'); oHostPreset.depends('tcp_payload', 'tls');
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
							'click': function() {
								var sel = document.getElementById('ff-domain-preset-sel');
								if (!sel || !sel.value) return;
								self.setFieldValue('settings', 'tcp_hostname', sel.value);
								ui.addNotification(null, E('p', {}, ['已填入域名：' + sel.value]), 'info');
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
								var h = hostInp.value.trim() || self.getFieldValue('settings', 'tcp_hostname') || '';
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

			var oTFile = value(s, 'tcp', 'tcp_payload_file', '载荷文件路径', '路由器上已有的二进制文件，1–1200 字节；例如 /etc/fakeflow/payloads/tcp-www.example.com-443.bin。');
			oTFile.depends('tcp_payload', 'custom');
			oTFile.onchange = function() { self.repaintPayloadLists(); };

			var oCap = s.taboption('tcp', form.DummyValue, '_tcp_capture', '域名测试与抓取二进制载荷');
			oCap.cfgvalue = function() { return ''; };
			oCap.renderWidget = function() {
				var capHost = E('input', {
					'type': 'text', 'class': 'cbi-input-text',
					'value': self.getFieldValue('settings', 'tcp_hostname') || 'www.example.com',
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

			var oTList = s.taboption('tcp', form.DummyValue, '_tcp_payload_list', '候选二进制载荷列表');
			oTList.cfgvalue = function() { return ''; };
			oTList.renderWidget = function() {
				return E('div', { 'id': 'ff-payload-list-tcp' }, [self.renderPayloadList('tcp')]);
			};

			select(s, 'tcp', 'tcp_tfo', 'TCP Fast Open', [['strip-syn', '首个 SYN 的 kind 34 替换为 NOP'], ['preserve', '保留 TFO']]);
			value(s, 'tcp', 'tcp_max_batches', '每次握手最多批数', '范围 1–32；握手重传的注入批次间隔至少 200 ms。');

			flag(s, 'udp', 'udp_enabled', '启用 UDP');
			select(s, 'udp', 'udp_trigger', '触发方向', [['egress', '仅出站'], ['both', '双向']],
				'双向模式只有在该流出现本地出站报文后，入站包才会触发向外发假包。');
			var oUdpPayload = select(s, 'udp', 'udp_payload', '载荷类型', [['sip', 'SIP'], ['custom', '自定义文件']]);
			oUdpPayload.onchange = function() { self.repaintPayloadLists(); };

			var oSip = value(s, 'udp', 'udp_sip_uri', 'SIP URI', '可直接手动输入，或从下方常用 SIP 预设一键填入。');
			oSip.depends('udp_payload', 'sip');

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
							'click': function() {
								var sel = document.getElementById('ff-sip-preset-sel');
								if (!sel || !sel.value) return;
								self.setFieldValue('settings', 'udp_sip_uri', sel.value);
								ui.addNotification(null, E('p', {}, ['已填入 SIP URI：' + sel.value]), 'info');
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
								var u = sipInp.value.trim() || self.getFieldValue('settings', 'udp_sip_uri') || '';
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

			var oMock = s.taboption('udp', form.DummyValue, '_udp_mock', '模拟生成 UDP 二进制载荷');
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
					'value': '1150', 'min': '1', 'max': '1200',
					'placeholder': '字节数 1~1200', 'style': 'max-width:8em;margin-right:0.4em'
				});
				kindSel.addEventListener('change', function() {
					sizeInp.value = (kindSel.value === 'stun') ? '28' : '1150';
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
					}, ['生成 UDP 二进制载荷'])
				]);
			};

			var oUFile = value(s, 'udp', 'udp_payload_file', '载荷文件路径', '路由器上已有的二进制文件，1–1200 字节；例如 /etc/fakeflow/payloads/preset_quic_1150b.bin。');
			oUFile.depends('udp_payload', 'custom');
			oUFile.onchange = function() { self.repaintPayloadLists(); };

			var oUList = s.taboption('udp', form.DummyValue, '_udp_payload_list', '候选二进制载荷列表');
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
		}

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
			button('预览 TOML', this.preview, 'ff-preview')
		]);

		poll.add(function() {
			return status().then(this.paintStatus.bind(this)).catch(function() {
				this.statusNode.replaceChildren(E('p', {}, ['暂时无法获取状态，等待重试……']));
			}.bind(this));
		}.bind(this), 5);

		return m.render().then(function(formNode) {
			['tcp_payload_file', 'udp_payload_file'].forEach(function(key) {
				var inp = formNode.querySelector('#widget\\.cbid\\.json\\.settings\\.' + key);
				if (inp) inp.addEventListener('input', function() { self.repaintPayloadLists(); });
			});
			self.repaintPayloadLists();

			return E('div', {}, [this.statusNode, toolbar, formNode,
				E('p', {}, ['表单保存会规范化 TOML 格式并移除注释；上次配置保存在 /etc/fakeflow.toml.luci-backup。']),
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
		var el = document.getElementById('widget.cbid.json.' + sec + '.' + key);
		if (el) return String(el.value || '');
		if (this.initialModel && this.initialModel[sec] && this.initialModel[sec][key] !== undefined) {
			return String(this.initialModel[sec][key]);
		}
		return '';
	},

	setFieldValue: function(sec, key, val) {
		var opt = this.map.lookupOption(key, sec);
		if (!opt || !opt.length) return;
		var o = opt[0];
		var el = document.getElementById('widget.cbid.' + o.config + '.' + sec + '.' + key);
		if (el) {
			el.value = val;
			el.dispatchEvent(new Event('change', { bubbles: true }));
		}
	},

	renderPayloadList: function(proto) {
		var self = this;
		var pKey = proto === 'tcp' ? 'tcp_payload' : 'udp_payload';
		var fKey = proto === 'tcp' ? 'tcp_payload_file' : 'udp_payload_file';
		var activeMode = this.getFieldValue('settings', pKey).trim();
		var activeFile = this.getFieldValue('settings', fKey).trim();

		var list = (this.payloads || []).filter(function(item) {
			var isUdp = item.name.indexOf('udp-') === 0 || item.name.indexOf('preset_quic_') === 0 || item.name.indexOf('preset_stun_') === 0 || item.kind === 'QUIC Initial' || item.kind === 'STUN Binding';
			return proto === 'udp' ? isUdp : !isUdp;
		});
		if (!list.length) {
			return E('p', { 'style': 'color:#666' }, ['当前暂无已生成的二进制载荷文件。']);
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

		return E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr' }, [
				E('th', { 'class': 'th' }, ['文件名']),
				E('th', { 'class': 'th' }, ['类型']),
				E('th', { 'class': 'th' }, ['大小']),
				E('th', { 'class': 'th' }, ['操作'])
			])
		].concat(list.map(function(item) {
			var isSelected = (activeFile !== '' && activeFile === item.path);
			var isActiveNow = (isSelected && activeMode === 'custom');
			var badgeNode = isActiveNow
				? E('span', {
					'style': 'display:inline-block;margin-left:0.5em;padding:1px 6px;border-radius:3px;font-size:11px;font-weight:bold;color:#fff;background:#2e7d32;'
				}, ['当前使用中'])
				: (isSelected
					? E('span', {
						'style': 'display:inline-block;margin-left:0.5em;padding:1px 6px;border-radius:3px;font-size:11px;color:#555;background:#e0e0e0;'
					}, ['已填入路径（未启用自定义文件）'])
					: null);

			return E('tr', {
				'class': 'tr',
				'style': isActiveNow ? 'background:#f1f8e9;' : null
			}, [
				E('td', { 'class': 'td' }, [
					E('span', { 'style': isActiveNow ? 'font-weight:bold;' : null }, [item.name]),
					badgeNode
				].filter(Boolean)),
				E('td', { 'class': 'td' }, [kindBadge(item.kind)]),
				E('td', { 'class': 'td' }, [String(item.size) + ' B']),
				E('td', { 'class': 'td' }, [
					E('button', {
						'type': 'button',
						'class': 'cbi-button cbi-button-apply',
						'style': 'margin-right:0.4em',
						'disabled': isActiveNow ? 'disabled' : null,
						'click': function() {
							self.setFieldValue('settings', pKey, 'custom');
							var pOpt = self.map.lookupOption(pKey, 'settings');
							if (pOpt && pOpt.length && pOpt[0].onchange) pOpt[0].onchange(null, 'settings', 'custom');
							self.map.checkDepends();
							self.setFieldValue('settings', fKey, item.path);
							self.repaintPayloadLists();
							ui.addNotification(null, E('p', {}, ['已选用载荷：' + item.path + '（请点击保存/保存并应用生效）']), 'info');
						}
					}, [isActiveNow ? '已选用' : '选用']),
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
		})));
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

	repaintDynamicWidgets: function() {
		var domBox = document.getElementById('ff-domain-preset-select-wrap');
		if (domBox) domBox.replaceChildren(this.buildDomainPresetSelect());

		var sipBox = document.getElementById('ff-sip-preset-select-wrap');
		if (sipBox) sipBox.replaceChildren(this.buildSipPresetSelect());

		this.repaintPayloadLists();
	},

	paintStatus: function(data) {
		var state = decode(data.status, {}), stats = decode(data.stats, {});
		var expanded = this.statusNode.querySelector('details[open]') !== null;
		var text = state.running ? (data.managed ? '运行中 · procd 托管' : '运行中 · 手动实例') : '已停止';
		var cards = [['fake_submit_ok', '假包提交成功'], ['tcp_synack_eligible', 'TCP 可注入握手'],
			['udp_early_seen', 'UDP 初期报文'], ['builder_failed', '假包构造失败']];
		this.statusNode.replaceChildren(E('h3', {}, [text]),
			E('p', {}, ['配置世代：' + (state.generation == null ? '—' : state.generation) + '；开机启动：' + (data.autostart ? '是' : '否')]),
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
			return { config: this.rawMode ? settings.raw : config.serialize(settings, this.map.data.sections('json', 'interface')),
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
			ui.showModal('TOML 预览', [E('pre', { 'style': 'max-height:60vh;overflow:auto' }, [c.config]),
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
