// Drives the Overview include (files/www/luci-static/resources/view/status/include/15_openwrt-mcp.js)
// against a stub of the LuCI and DOM primitives it uses and a fake rpcd. Run by TestLuciOverviewSmoke.
import fs from 'node:fs';
import assert from 'node:assert/strict';

const src = fs.readFileSync(process.argv[2], 'utf8');

// LuCI's E() flattens one level only: an array inside the children array is printed as text.
// A lone string child (not in an array) goes in with innerHTML, so it is markup: htmlSinks keeps
// every one the include hands over, and test 17 checks that no agent text is among them.
const htmlSinks = [];
function el(tag, attrs, children) {
	const n = { tag, attrs: {}, children: [], listeners: {}, disabled: false, checked: false };
	n.appendChild = c => { n.children.push(c); return c; };
	n.replaceChildren = (...c) => { n.children = c.flat(Infinity); };
	n.addEventListener = (ev, fn) => { n.listeners[ev] = fn; };
	n.querySelectorAll = sel => {
		const out = [];
		const walk = x => { if (typeof x === 'string') return; if (x.tag === sel) out.push(x); x.children.forEach(walk); };
		n.children.forEach(walk);
		return out;
	};
	for (const [k, v] of Object.entries(attrs || {})) {
		if (v === null || v === undefined) continue;
		if (typeof v === 'function') n.listeners[k] = v; else { n.attrs[k] = v; if (k === 'disabled') n.disabled = true; }
	}
	const add = (c, nested) => { if (Array.isArray(c)) { if (nested) n.children.push('[object HTMLElement]'); else c.forEach(x => add(x, true)); } else if (c !== undefined && c !== null && c !== '') n.children.push(c); };
	if (typeof children === 'string') htmlSinks.push(children);
	add(children);
	return n;
}
function E(tag, attrs, children) {
	if (attrs !== undefined && (typeof attrs !== 'object' || Array.isArray(attrs) || attrs.tag)) { children = attrs; attrs = {}; }
	return el(tag, attrs, children);
}
const text = n => typeof n === 'string' ? n : (n.tag === 'style' ? '' : (n.children || []).map(text).join(' ').replace(/\s+/g, ' '));
const walk = (n, f) => { if (typeof n === 'string') return; f(n); n.children.forEach(c => walk(c, f)); };
const find = (n, pred) => { const out = []; walk(n, x => { if (pred(x)) out.push(x); }); return out; };
const byAct = (n, act) => find(n, x => x.attrs['data-act'] === act);

const calls = [];
let state, writable = true, decideReply = null, statusFails = false;
const handlers = {
	status: () => { if (statusFails) throw new Error('rpcd said no'); return state.st; },
	tools: () => state.tools,
	end_permit_all: p => { calls.push([ 'end', p ]); return { removed: 1 }; },
	decide: p => { calls.push(p); return decideReply ? decideReply(p) : { id: p[0], state: 'allowed' }; },
	access: () => writable,
};
const rpc = { declare: o => (...args) => { try { return Promise.resolve(handlers[o.method](args)); } catch (e) { return Promise.reject(e); } } };
const notes = [], modals = [];
const ui = { addNotification: (t, n) => notes.push(text(n)), showModal: (t, c) => modals.push(c), hideModal: () => { modals.length = 0; } };
const baseclass = { extend: o => o };
String.prototype.format = function(...a) { let i = 0; return this.replace(/%[sd]/g, () => String(a[i++])); };
const inc = new Function('baseclass', 'rpc', 'ui', 'E', 'L', '_', src)(
	baseclass, rpc, ui, E, { url: p => '/cgi-bin/luci/' + p, dom: { create: E } }, s => s);

const iso = ms => new Date(Date.now() + ms).toISOString();
function fresh() {
	calls.length = 0; notes.length = 0; modals.length = 0; writable = true; decideReply = null; statusFails = false;
	state = {
		st: { pending: [], permit_all: [], requests: [
			{ id: 'aaaa1111', client: 'claude-code', tool: 'uci_apply', scope: 'wireless.radio1.disabled', args: 'set wireless.radio1.disabled=1',
				state: 'open', created: iso(-41e3), expires: iso(500e3) },
			{ id: 'bbbb2222', client: 'claude-code', tool: 'exec', scope: 'sh', state: 'open', created: iso(-5e3), expires: iso(500e3) },
			{ id: 'cccc3333', client: 'claude-code', tool: 'logread', scope: '*', state: 'allowed', created: iso(-99e3), expires: iso(500e3) },
		] },
		tools: { groups: [
			{ id: 'configuration', title: 'Configuration', tools: [ { name: 'uci_apply', title: 'Change configuration (auto-rollback)', badge: 'write' } ] },
			{ id: 'raw', title: 'Raw access', tools: [ { name: 'exec', title: 'Run a command (no shell)', badge: 'shell' } ] },
		] },
	};
}
const draw = async () => inc.render(await inc.load());
const flush = () => new Promise(r => setTimeout(r, 0));
const card = (root, id) => find(root, x => x.attrs['data-request'] === id)[0];

// 1. open requests are shown in the owner's words; answered ones are not
fresh();
{
	const root = await draw();
	assert.equal(find(root, x => x.attrs['data-request']).length, 2);
	const t = text(root);
	assert.match(t, /2 requests waiting/);
	assert.match(t, /Claude Code wants to turn off Wi-Fi radio 1/);
	assert.match(t, /Changes things/);
	assert.match(t, /Claude Code wants to run a command as root Full control/);
	assert.doesNotMatch(t, /wireless\.radio1|uci_apply|cccc3333|logread|\[object|\d{4}-\d\d-\d\dT/, 'no machine text');
	assert.equal(byAct(root, 'open')[0].attrs.href, '/cgi-bin/luci/admin/services/openwrt-mcp');
	assert.match(text(byAct(root, 'open')[0]), /Open MCP Server/);
}

// 2. nothing to answer: the include renders nothing, so LuCI hides it
fresh();
{
	state.st.requests = state.st.requests.map(r => ({ ...r, state: 'denied' }));
	assert.equal(await draw(), null);
	state.st.requests = [];
	assert.equal(await draw(), null);
}

// 3. a rollback awaiting confirmation alone is enough to show it
fresh();
{
	state.st.requests = [];
	state.st.pending = [ { token: 't', client: 'claude-code', configs: [ 'wireless', 'firewall' ], deadline: iso(60e3) } ];
	const t = text(await draw());
	assert.match(t, /A change to wireless, firewall by Claude Code is waiting for confirmation\. It undoes itself in \d+ s\./);
}

// 4. one request says "1 request", and Allow is exactly what was asked, for the page's default time
fresh();
{
	state.st.requests = state.st.requests.slice(0, 1);
	const root = await draw();
	assert.match(text(root), /1 request waiting/);
	const c = card(root, 'aaaa1111');
	assert.match(byAct(c, 'allow')[0].attrs.class, /cbi-button-action/);
	byAct(c, 'allow')[0].listeners.click();
	await flush();
	assert.deepEqual(calls, [ [ 'aaaa1111', 'allow', 'exact', '4h', false, 0 ] ]);
	assert.match(text(c), /Allowed for 4 hours/);
	assert.equal(byAct(c, 'allow').length, 0, 'the buttons are gone once answered');
}

// 5. Deny, with a gap before it so it is never next to the primary button
fresh();
{
	const root = await draw();
	const deny = byAct(card(root, 'aaaa1111'), 'deny')[0];
	assert.match(deny.attrs.class, /cbi-button-negative mcp-sep/);
	deny.listeners.click();
	await flush();
	assert.deepEqual(calls, [ [ 'aaaa1111', 'deny', 'exact', '4h', false, 0 ] ]);
	assert.match(text(card(root, 'aaaa1111')), /Denied/);
}

// 6. a root command cannot be allowed from here: it needs the page's second confirmation
fresh();
{
	const root = await draw();
	const c = card(root, 'bbbb2222');
	assert.equal(byAct(c, 'allow').length, 0);
	assert.equal(byAct(c, 'deny').length, 1);
}

// 7. a request the daemon says needs confirming asks first, then retries with confirm
fresh();
{
	decideReply = p => p[4] ? { id: p[0], state: 'allowed' } : { error: 'this grant lets claude-code run sh', code: 'needs_confirm' };
	const root = await draw();
	byAct(card(root, 'aaaa1111'), 'allow')[0].listeners.click();
	await flush();
	assert.equal(calls.length, 1);
	assert.equal(modals.length, 1);
	const m = { tag: 'x', attrs: {}, children: modals[0] };
	const [ ack ] = find(m, x => x.tag === 'input');
	const go = byAct(m, 'confirm-shell')[0];
	assert.ok(go.disabled, 'disabled until ticked');
	ack.checked = true; ack.listeners.change();
	go.listeners.click();
	await flush();
	assert.equal(calls.length, 2);
	assert.equal(calls[1][4], true);
}

// 8. a refusal reaches the owner and leaves the buttons usable
fresh();
{
	decideReply = () => ({ error: 'request aaaa1111 is already allowed' });
	const root = await draw();
	const c = card(root, 'aaaa1111');
	byAct(c, 'allow')[0].listeners.click();
	await flush();
	assert.equal(notes.length, 1);
	assert.match(notes[0], /request aaaa1111 is already allowed/);
	assert.ok(byAct(c, 'allow').every(b => !b.disabled));
}

// 9. a LuCI account with only the read ACL sees the request and can only open the page
fresh();
{
	writable = false;
	const root = await draw();
	const acts = find(root, x => x.attrs['data-act']).map(a => a.attrs['data-act']);
	assert.deepEqual([ ...new Set(acts) ], [ 'open' ]);
}

// 10. a daemon or rpcd that fails must not break Overview: the include just hides
fresh();
{
	statusFails = true;
	assert.equal(await draw(), null);
}

// 11. a running Permit all alone shows the include, loudly, with End now
fresh();
{
	state.st.requests = [];
	state.st.permit_all = [ { client: 'claude-code', expires: iso(23 * 60e3) } ];
	const root = await draw();
	assert.match(text(root), /Full access is on for Claude Code · (22|23) min left/);
	const b = find(root, x => x.attrs['data-permit-all'])[0];
	assert.match(b.attrs.class, /alert-message error/);
	assert.equal(b.attrs.role, 'alert');
	const end = byAct(root, 'end-permit-all')[0];
	end.listeners.click({ target: end });
	await flush();
	assert.deepEqual(calls, [ [ 'end', [ 'claude-code' ] ] ]);
	assert.match(text(root), /Ended/);
}

// 12. no end date is said as such, and a read-only account gets the banner without the button
fresh();
{
	state.st.requests = [];
	state.st.permit_all = [ { client: 'claude-code', expires: '' } ];
	writable = false;
	const root = await draw();
	assert.match(text(root), /Full access is on for Claude Code · until you remove it/);
	assert.equal(byAct(root, 'end-permit-all').length, 0);
}

// 13. at most three requests are listed; the rest are counted
fresh();
{
	for (let i = 0; i < 4; i++)
		state.st.requests.push({ id: 'ext' + i, client: 'claude-code', tool: 'pkg_change', scope: '*', state: 'open', created: iso(-i * 1000), expires: iso(500e3) });
	const root = await draw();
	assert.equal(find(root, x => x.attrs['data-request']).length, 3);
	assert.match(text(root), /6 requests waiting/);
	assert.match(text(root), /and 3 more/);
}
// 14. live grants are listed with their time left; look-only alone keeps the include hidden
fresh();
{
	state.st.requests = [];
	state.tools.groups.push({ id: 'status', title: 'Status', tools: [ { name: 'logread', title: 'Read log', badge: 'read' }, { name: 'system_status', title: 'Status', badge: 'read' } ] });
	state.st.policies = [ { client: 'claude-code', tools: [ 'logread', 'system_status' ], scopes: [], expires: '', enabled: true, expired: false } ];
	assert.equal(await draw(), null, 'look-only grants stay quiet');
	state.st.policies.push({ client: 'claude-code', tools: [ 'uci_apply' ], scopes: [ 'wireless' ], expires: iso(2 * 3600e3), enabled: true, expired: false });
	state.st.policies.push({ client: 'claude-code', tools: [ 'uci_apply' ], scopes: [ 'firewall' ], expires: iso(30 * 60e3), enabled: true, expired: false });
	state.st.policies.push({ client: 'claude-code', tools: [ 'exec' ], scopes: [ '*' ], expires: iso(60e3), enabled: true, expired: true });
	const root = await draw();
	const t = text(root);
	assert.match(t, /Currently allowed/);
	assert.match(t, /Claude Code Looks only read the system log, look at the router status · until you remove it/);
	assert.match(t, /Claude Code Changes things change router settings · (1 h 59 min|2 h) left/);
	assert.doesNotMatch(t, /Full control|run a command|uci_apply|\[object/, 'an expired grant is not listed');
	assert.equal(find(root, x => x.attrs['data-grant']).length, 2);
}

// 15. Permit all covers the assistant: its grants are not repeated under the banner
fresh();
{
	state.st.requests = [];
	state.st.permit_all = [ { client: 'claude-code', expires: iso(23 * 60e3) } ];
	state.st.policies = [ { client: 'claude-code', tools: [ 'uci_apply' ], scopes: [ '*' ], expires: iso(23 * 60e3), enabled: true, expired: false } ];
	const root = await draw();
	assert.equal(find(root, x => x.attrs['data-grant']).length, 0);
	assert.doesNotMatch(text(root), /Currently allowed/);
}
// 16. a request for one call is allowed once, with no breadth or time sent, and never as a timed grant;
// a root command still waits for the page, where its arguments are shown
fresh();
{
	const call = (id, tool, scope) => ({ id, kind: 'call', client: 'claude-code', tool, scope, args: '{"x":1}', state: 'open', created: iso(-5e3), expires: iso(500e3) });
	state.st.requests = [ call('call0001', 'uci_apply', 'wireless.radio1.disabled'), call('call0002', 'exec', 'sh') ];
	const root = await draw();
	const c = card(root, 'call0001');
	assert.match(text(c), /Allow this call/);
	assert.doesNotMatch(text(c), /4 hours/, 'a call is not allowed for a time');
	byAct(c, 'allow')[0].listeners.click();
	await flush();
	assert.deepEqual(calls, [ [ 'call0001', 'allow', undefined, undefined, false, 0 ] ]);
	assert.match(text(c), /Allowed once/);
	assert.equal(byAct(card(root, 'call0002'), 'allow').length, 0, 'a root command is allowed on the page, where its arguments are shown');
}

// 18. a list is one line with one answer: it says what is on it and sends the list it showed (rev)
fresh();
{
	const item = (tool, scope, root) => ({ tool, scope, args: '', root: !!root });
	const list = (id, rev, items) => ({ id, client: 'claude-code', tool: items[0].tool, scope: items[0].scope, rev, items, state: 'open', created: iso(-5e3), expires: iso(500e3) });
	state.st.requests = [ list('list0001', 2, [ item('uci_apply', 'wireless.radio1.disabled'), item('pkg_change', 'tcpdump'), item('pkg_change', 'mtr') ]),
		list('list0002', 0, [ item('uci_apply', 'network.wg0 firewall.wg_in'), item('exec', 'sh', true) ]) ];
	const root = await draw();
	const c = card(root, 'list0001');
	assert.match(text(c), /Claude Code wants to do 3 things Changes things/);
	assert.match(text(c), /Wi-Fi radio 1.*, install or remove software/, 'the line says what is on the list');
	byAct(c, 'allow')[0].listeners.click();
	await flush();
	assert.deepEqual(calls, [ [ 'list0001', 'allow', 'exact', '4h', false, 2 ] ]);
	const c2 = card(root, 'list0002');
	assert.match(text(c2), /do 2 things, 1 of them as root Full control/);
	assert.match(text(c2), /change the network settings and the firewall settings, run a command as root/);
	assert.equal(byAct(c2, 'allow').length, 0, 'a list with a root command is allowed on the page, where the command is written out');
	assert.equal(byAct(c2, 'deny').length, 1);
}

// 19. a list that grew after it was drawn is not allowed: the daemon's refusal is shown
fresh();
{
	decideReply = () => ({ error: 'request aaaa1111 has changed since it was shown', code: 'changed' });
	const c = card(await draw(), 'aaaa1111');
	byAct(c, 'allow')[0].listeners.click();
	await flush();
	assert.match(notes[0], /has changed since it was shown/);
	assert.equal(modals.length, 0, 'it is not a confirmation to click through');
}

// 20. a grant of exact root commands is not shown as any command
fresh();
{
	state.st.requests = [];
	state.st.policies = [ { client: 'claude-code', tools: [ 'exec' ], scopes: [], calls: [ 'reload_config' ], expires: iso(3600e3), enabled: true, expired: false } ];
	const t = text(await draw());
	assert.match(t, /Full control run the exact root commands you allowed/);
	assert.doesNotMatch(t, /run a command as root/);
}

// 17. text an agent chose is never markup (audit 6.7: LuCI puts a lone string child in with innerHTML):
// a scope, the arguments and the daemon's refusal that quotes them reach LuCI only as text
fresh();
{
	const P = '<img src=x onerror=PWN>';
	state.st.requests = [
		{ id: 'call0001', kind: 'call', client: 'claude-code', tool: 'uci_apply', scope: P + 'SCOPE', args: P + 'ARGS',
			state: 'open', created: iso(-5e3), expires: iso(500e3) },
		{ id: 'dddd4444', client: 'claude-code', tool: 'uci_apply', scope: P + 'GRANT', args: P + 'GRANTARGS',
			state: 'open', created: iso(-9e3), expires: iso(500e3) },
		{ id: 'list0003', client: 'claude-code', tool: P + 'TOOL', scope: P, state: 'open', created: iso(-3e3), expires: iso(500e3),
			items: [ { tool: P + 'TOOL', scope: P, args: P }, { tool: 'exec', scope: P, args: P, root: true } ] },
	];
	decideReply = p => p[4] ? { id: p[0], state: 'allowed' } : { error: 'this grant lets claude-code run ' + P + 'ERR', code: 'needs_confirm' };
	const root = await draw();
	byAct(card(root, 'dddd4444'), 'allow')[0].listeners.click();
	await flush();
	statusFails = true;
	decideReply = () => { throw new Error(P + 'THROWN'); };
	byAct(card(root, 'call0001'), 'allow')[0].listeners.click();
	await flush();
	assert.ok(modals.length + notes.length > 0, 'the refusal reached the owner');
	const leaked = htmlSinks.filter(h => h.includes('<img'));
	assert.deepEqual(leaked, [], 'agent text was handed to LuCI as HTML');
}

console.log('ok');
