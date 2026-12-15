'use strict';
'require baseclass';

/* UCI-backed FakeFlow form schema. The authoritative config lives in
 * /etc/config/fakeflow; rpcd reads/writes it directly. This module only
 * supplies defaults and validates/serializes the form model as JSON. */
var fields = {
	tcp_enabled: ['bool', true], tcp_directions: ['directions', 'both'],
	tcp_payload: ['enum', 'http', ['http', 'tls', 'https', 'custom']],
	tcp_domains: ['string', ''],
	tcp_tfo: ['enum', 'strip-syn', ['strip-syn', 'preserve']], tcp_max_batches: ['number', 3, 1, 32],
	udp_enabled: ['bool', true], udp_trigger: ['enum', 'egress', ['egress', 'both']],
	udp_payload: ['enum', 'sip', ['sip', 'custom']],
	udp_sip_uris: ['string', ''],
	udp_initial_packets: ['number', 5, 1, 32],
	udp_idle_timeout_seconds: ['number', 30, 1, 3600],
	injection_ttl: ['number', 3, 1, 255], injection_repeat: ['number', 2, 1, 8],
	injection_estimate_hops: ['bool', true], injection_dynamic_percent: ['number', 0, 0, 99],
	injection_max_packets_per_second: ['number', 1000, 1, 1000000],
	injection_burst: ['number', 2000, 1, 1000000], injection_allow_private: ['bool', false],
	injection_manual_remote_ttl: ['number', 0, 0, 255],
	filter_mode: ['enum', 'off', ['off', 'allow', 'deny']],
	// Single form field stored as one UCI option; normalized comma-separated.
	filter_ranges: ['string', ''],
	payloads_directory: ['string', '/etc/fakeflow/payloads'],
	payloads_tcp_active: ['string', ''], payloads_udp_active: ['string', ''],
	runtime_tcp_entries: ['number', 8192, 64, 1048576], runtime_udp_entries: ['number', 8192, 64, 1048576],
	runtime_lease_seconds: ['number', 10, 4, 60]
};

function portRanges(text) {
	if (typeof text !== 'string') throw new Error('过滤端口格式无效。');
	if (!text.trim()) return [];
	var parts = text.split(',').map(function(p) { return p.trim(); });
	if (parts.length > 16) throw new Error('过滤端口最多 16 项，请合并连续端口或精简规则。');
	return parts.map(function(p) {
		if (!/^\d{1,5}(-\d{1,5})?$/.test(p))
			throw new Error('过滤端口项无效：' + (p || '（空项）') + '；示例：80, 443, 1000-4443');
		var ab = p.split('-'), a = +ab[0], b = ab.length > 1 ? +ab[1] : a;
		if (a < 1 || a > 65535 || b < 1 || b > 65535 || b < a)
			throw new Error('过滤端口范围无效：' + p + '（端口需在 1–65535，且起始端口不大于结束端口）。');
		return ab.length > 1 ? a + '-' + b : String(a);
	});
}
function defaults() {
	var values = {};
	Object.keys(fields).forEach(function(k) {
		values[k] = fields[k][0] === 'bool' ? (fields[k][1] ? '1' : '0') : String(fields[k][1]);
	});
	return values;
}
function parse(text) {
	var obj;
	try { obj = typeof text === 'string' ? JSON.parse(text) : text; }
	catch (_) { throw new Error('无法解析配置数据，请检查 /etc/config/fakeflow。'); }
	if (!obj || typeof obj !== 'object') throw new Error('配置数据格式无效。');
	var settings = defaults(), src = obj.settings || {};
	Object.keys(fields).forEach(function(k) {
		if (src[k] === undefined || src[k] === null) return;
		var v = String(src[k]);
		if (fields[k][0] === 'bool') {
			if (v === 'true') v = '1'; else if (v === 'false') v = '0';
		}
		settings[k] = v;
	});
	var interfaces = [];
	(Array.isArray(obj.interface) ? obj.interface : []).forEach(function(d) {
		if (!d) return;
		interfaces.push({ name: String(d.name || ''), mode: String(d.mode || 'ethernet') });
	});
	return { settings: settings, interface: interfaces };
}
function serialize(settings, interfaces) {
	var out = {};
	Object.keys(fields).forEach(function(id) {
		var spec = fields[id], value = settings[id];
		if (value === undefined || value === null)
			value = spec[0] === 'bool' ? (spec[1] ? '1' : '0') : String(spec[1]);
		value = String(value);
		if (spec[0] === 'bool') {
			if (value === 'true') value = '1'; else if (value === 'false') value = '0';
			if (value !== '0' && value !== '1') throw new Error(id + ': 开关值无效。');
		} else if (spec[0] === 'number') {
			if (!/^\d+$/.test(value) || +value < spec[2] || +value > spec[3])
				throw new Error(id + ': 数值超出范围。');
			value = String(+value);
		} else if (spec[0] === 'enum') {
			if (spec[2].indexOf(value) < 0) throw new Error(id + ': 选项无效。');
		} else if (spec[0] === 'directions') {
			if (['both', 'active', 'passive'].indexOf(value) < 0) throw new Error('TCP 方向无效。');
		} else if (id === 'filter_ranges') {
			value = portRanges(value).join(',');
		} else if (/[\x00-\x1f]/.test(value)) {
			throw new Error(id + ': 文本不能包含控制字符或换行。');
		}
		out[id] = value;
	});
	if (!Array.isArray(interfaces) || !interfaces.length || interfaces.length > 8)
		throw new Error('需要配置 1–8 个接口。');
	var names = Object.create(null), modes = {}, ifOut = [];
	interfaces.forEach(function(d) {
		var name = String((d && d.name) || ''), mode = String((d && d.mode) || 'ethernet');
		if (!/^[A-Za-z0-9_.:-]{1,15}$/.test(name) || names[name])
			throw new Error('接口名称无效或重复。');
		if (['ethernet', 'pppoe', 'l3'].indexOf(mode) < 0)
			throw new Error('接口模式无效。');
		names[name] = true; modes[mode] = true;
		ifOut.push({ name: name, mode: mode });
	});
	if (modes.pppoe && modes.l3) throw new Error('同一实例不能同时使用物理 PPPoE 和 L3 模式。');
	if (+out.injection_burst < +out.injection_repeat) throw new Error('突发额度不能小于每批副本数。');
	return JSON.stringify({ settings: out, interface: ifOut });
}
return baseclass.extend({ fields: fields, defaults: defaults, parse: parse, serialize: serialize });
