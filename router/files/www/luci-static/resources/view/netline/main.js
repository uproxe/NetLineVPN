'use strict';
'require view';
'require fs';
'require ui';
'require poll';
'require dom';

/*
 * NetLine VPN для роутера — страница «Службы → NetLine VPN».
 * Всё делает команда /usr/bin/netline (ответ в JSON); страница только показывает и передаёт нажатия.
 */

const FLAGS = L.resource('netline/flags/');
const TERMS = 'https://www.cloudflare.com/application/terms/';

function call(args) {
	return fs.exec('/usr/bin/netline', args).then(function (r) {
		let o = null;
		try { o = JSON.parse(r.stdout || 'null'); } catch (e) { o = null; }
		if (!o) throw new Error((r.stderr || r.stdout || '').trim() || 'Команда netline не ответила (код ' + r.code + ')');
		if (o.error) throw new Error(o.error);
		return o;
	});
}

function notify(msg, bad) {
	ui.addNotification(null, E('p', {}, msg), bad ? 'danger' : 'info');
	if (!bad) window.setTimeout(function () { document.querySelectorAll('.alert-message.info').forEach(function (n) { n.remove(); }); }, 4000);
}

function flag(cc) {
	cc = String(cc || '').toLowerCase();
	return /^[a-z]{2}$/.test(cc) ? E('img', { 'class': 'nl-flag', src: FLAGS + cc + '.svg', alt: '', onerror: 'this.remove()' }) : '';
}

/** Название с флагами-эмодзи → текст и картинки флагов */
function nameNodes(name) {
	const out = [];
	const re = /(\uD83C[\uDDE6-\uDDFF])(\uD83C[\uDDE6-\uDDFF])/g;
	let last = 0, m;
	name = String(name || '');
	while ((m = re.exec(name))) {
		if (m.index > last) out.push(name.slice(last, m.index));
		out.push(flag(String.fromCharCode(m[1].charCodeAt(1) - 0xDDE6 + 97, m[2].charCodeAt(1) - 0xDDE6 + 97)));
		last = re.lastIndex;
	}
	if (last < name.length) out.push(name.slice(last));
	return out;
}

let regionNames = null;
function countryName(cc) {
	try {
		if (!regionNames) regionNames = new Intl.DisplayNames(['ru'], { type: 'region' });
		return regionNames.of(String(cc).toUpperCase()) || cc;
	} catch (e) { return cc; }
}

function bytes(n) {
	n = n > 0 ? n : 0;
	const u = ['Б', 'КБ', 'МБ', 'ГБ'];
	let i = 0;
	while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
	return (i ? n.toFixed(n < 10 ? 1 : 0) : Math.round(n)) + ' ' + u[i];
}

function ago(t) {
	if (!t) return 'ещё не обновлялась';
	const m = Math.round((Date.now() - t) / 60000);
	if (m < 1) return 'обновлена только что';
	if (m < 60) return 'обновлена ' + m + ' мин назад';
	const h = Math.round(m / 60);
	return h < 48 ? 'обновлена ' + h + ' ч назад' : 'обновлена ' + Math.round(h / 24) + ' дн. назад';
}

function duration(ms) {
	const s = Math.floor(ms / 1000), h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60);
	return h ? h + ' ч ' + m + ' мин' : m ? m + ' мин' : s + ' с';
}

const CSS = `
.nl { max-width: 860px; }
.nl-head { display:flex; align-items:center; gap:12px; margin: 4px 0 16px; }
.nl-head svg { width: 40px; height: 40px; flex: none; }
.nl-head h2 { margin: 0; padding: 0; border: 0; font-size: 1.5em; }
.nl-head .nl-ver { opacity: .6; font-size: .9em; }
.nl-card { border: 1px solid rgba(127,127,127,.25); border-radius: 14px; padding: 18px 20px; margin-bottom: 16px; background: rgba(127,127,127,.06); }
.nl-status { display:flex; align-items:center; gap:18px; flex-wrap: wrap; }
.nl-power { width: 84px; height: 84px; border-radius: 50%; border: 3px solid rgba(127,127,127,.45); background: transparent; cursor: pointer;
  display:flex; align-items:center; justify-content:center; flex:none; color: inherit; transition: all .2s; padding: 0; }
.nl-power svg { width: 34px; height: 34px; }
.nl-power:hover { border-color: #38BDF8; }
.nl-on .nl-power { border-color: #34D399; color: #34D399; box-shadow: 0 0 0 6px rgba(52,211,153,.12); }
.nl-connecting .nl-power { border-color: #38BDF8; color: #38BDF8; animation: nl-pulse 1.4s infinite; }
.nl-error .nl-power { border-color: #F87171; color: #F87171; }
@keyframes nl-pulse { 50% { box-shadow: 0 0 0 9px rgba(56,189,248,.15); } }
.nl-state { font-size: 1.35em; font-weight: 650; }
.nl-on .nl-state { color: #34D399; } .nl-error .nl-state { color: #F87171; }
.nl-sub { opacity: .75; margin-top: 3px; word-break: break-word; }
.nl-geo { display:flex; align-items:center; gap:8px; margin-top: 6px; }
.nl-geo .nl-ip { opacity: .65; font-variant-numeric: tabular-nums; }
.nl-speed { margin-top: 6px; opacity: .8; font-variant-numeric: tabular-nums; }
.nl-flag { width: 1.35em; height: 1em; border-radius: 2px; vertical-align: -0.12em; margin: 0 .15em; object-fit: cover; }
.nl-link { background: none; border: 0; color: #38BDF8; cursor: pointer; padding: 0; font: inherit; text-decoration: underline; }
.nl-warn { border-color: rgba(251,191,36,.6); background: rgba(251,191,36,.08); }
.nl-title { font-size: .8em; text-transform: uppercase; letter-spacing: .06em; opacity: .65; font-weight: 650; margin: 14px 0 6px; }
.nl-title:first-child { margin-top: 0; }
.nl-row { display:flex; align-items:center; gap: 10px; padding: 8px 10px; border-radius: 10px; cursor: pointer; }
.nl-row:hover { background: rgba(127,127,127,.1); }
.nl-row.nl-active { background: rgba(56,189,248,.14); }
.nl-row input[type=radio] { margin: 0; flex: none; }
.nl-row .nl-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.nl-badge { font-size: .72em; font-weight: 700; padding: 2px 7px; border-radius: 6px; background: rgba(127,127,127,.18); letter-spacing: .03em; flex: none; }
.nl-muted { opacity: .6; font-size: .9em; }
.nl-x { background: none; border: 0; color: inherit; opacity: .5; cursor: pointer; font-size: 1.2em; padding: 0 6px; }
.nl-x:hover { opacity: 1; color: #F87171; }
.nl-sub-head { display:flex; align-items:center; gap: 8px; flex-wrap: wrap; margin-top: 14px; }
.nl-sub-head .nl-name { font-weight: 650; }
.nl-add { display:flex; gap: 10px; align-items: flex-start; flex-wrap: wrap; }
.nl-add textarea { flex: 1; min-width: 240px; min-height: 64px; font-family: monospace; font-size: .9em; }
.nl-hints { margin: 6px 0 10px 1.2em; padding: 0; } .nl-hints li { margin: 4px 0; }
.nl-log { max-height: 40vh; overflow: auto; font-size: .8em; white-space: pre-wrap; word-break: break-all; background: rgba(127,127,127,.1); padding: 8px; border-radius: 8px; }
.nl-check { display:flex; gap: 10px; align-items: flex-start; } .nl-check input { margin-top: 4px; }
`;

const LOGO = '<svg viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg"><rect width="64" height="64" rx="14" fill="#0B1220"/>' +
	'<line x1="16" y1="32" x2="48" y2="32" stroke="#38BDF8" stroke-width="4" stroke-linecap="round"/>' +
	'<circle cx="14" cy="32" r="6" fill="#38BDF8"/><circle cx="50" cy="32" r="6" fill="#38BDF8"/></svg>';
const POWER = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M12 3v9"/><path d="M6.3 7.3a8 8 0 1 0 11.4 0"/></svg>';

return view.extend({
	load: function () {
		return call(['state']).catch(function (e) { return { loadError: e.message }; });
	},

	render: function (st) {
		this.st = st;
		const root = E('div', { 'class': 'nl' }, [E('style', {}, CSS)]);
		const head = E('div', { 'class': 'nl-head' });
		head.innerHTML = LOGO;
		head.appendChild(E('h2', {}, 'NetLine VPN'));
		head.appendChild(E('span', { 'class': 'nl-ver' }, st.version ? 'версия ' + st.version : ''));
		root.appendChild(head);
		if (st.loadError) {
			root.appendChild(E('div', { 'class': 'nl-card nl-warn' }, [E('p', {}, 'Не удалось получить данные: ' + st.loadError)]));
			return root;
		}
		this.statusBox = E('div', { 'class': 'nl-card' });
		this.warnBox = E('div');
		this.listBox = E('div', { 'class': 'nl-card' });
		this.settingsBox = E('div', { 'class': 'nl-card' });
		root.appendChild(this.statusBox);
		root.appendChild(this.warnBox);
		root.appendChild(this.listBox);
		root.appendChild(this.settingsBox);
		this.renderAll();
		poll.add(L.bind(this.refreshStatus, this), 3);
		return root;
	},

	renderAll: function () {
		this.renderStatus(this.st.status || { state: 'off' });
		this.renderWarn();
		this.renderList();
		this.renderSettings();
	},

	reload: function () {
		return call(['state']).then(L.bind(function (st) { this.st = st; this.renderAll(); }, this))
			.catch(function (e) { notify(e.message, true); });
	},

	refreshStatus: function () {
		return call(['status', 'speed']).then(L.bind(function (s) {
			const was = (this.st.status || {}).state;
			this.st.status = s;
			this.renderStatus(s);
			if (was !== s.state) this.renderList();
		}, this)).catch(function () {});
	},

	// ───────── состояние подключения ─────────

	renderStatus: function (s) {
		const box = this.statusBox;
		const state = s.state || 'off';
		box.className = 'nl-card nl-' + state;
		let title = 'Не подключено', sub = 'VPN для роутера и всех устройств сети выключен';
		if (state === 'connecting') { title = 'Подключение…'; sub = s.note || (s.stage === 'check' ? 'Проверяем, что сервер пропускает трафик' : 'Запускаем VPN'); }
		else if (state === 'on') { title = 'Подключено'; sub = 'Весь трафик роутера и устройств сети идёт через ' + (s.label || 'сервер') + (s.since ? ' · ' + duration(Date.now() - s.since) : ''); }
		else if (state === 'error') { title = 'Не удалось подключиться'; sub = s.error || ''; }

		const power = E('button', { 'class': 'nl-power', title: state === 'on' ? 'Отключить' : state === 'connecting' ? 'Отменить' : 'Подключить',
			click: ui.createHandlerFn(this, 'toggle') });
		power.innerHTML = POWER;
		const info = E('div', { style: 'flex:1;min-width:220px' }, [
			E('div', { 'class': 'nl-state' }, title),
			E('div', { 'class': 'nl-sub' }, sub)
		]);
		if (state === 'on' && (s.country || s.ip)) {
			info.appendChild(E('div', { 'class': 'nl-geo' }, [flag(s.country), s.country ? E('span', {}, countryName(s.country)) : '', s.ip ? E('span', { 'class': 'nl-ip' }, s.ip) : '']));
		}
		if (state === 'on' && s.speed) {
			info.appendChild(E('div', { 'class': 'nl-speed' }, '↓ ' + bytes(s.speed.down) + '/с   ↑ ' + bytes(s.speed.up) + '/с'));
		}
		const actions = E('div', { style: 'display:flex;gap:10px;flex-wrap:wrap;margin-top:10px' });
		if (state === 'connecting') actions.appendChild(E('button', { 'class': 'cbi-button cbi-button-neutral', click: ui.createHandlerFn(this, 'disconnect') }, 'Отменить'));
		if (state === 'error') actions.appendChild(E('button', { 'class': 'nl-link', click: ui.createHandlerFn(this, 'why') }, 'Почему?'));
		if (actions.childNodes.length) info.appendChild(actions);
		dom.content(box, E('div', { 'class': 'nl-status' }, [power, info]));
	},

	toggle: function () {
		const s = (this.st.status || {}).state;
		if (s === 'on' || s === 'connecting') return this.disconnect();
		return this.connect();
	},

	connect: function () {
		if (this.st.selected && this.st.selected.builtin === 'warp' && !this.st.warp.accepted) {
			return this.warpConsent(L.bind(this.connect, this));
		}
		return call(['connect']).then(L.bind(this.refreshStatus, this)).catch(function (e) { notify(e.message, true); });
	},

	disconnect: function () {
		return call(['disconnect']).then(L.bind(this.refreshStatus, this)).catch(function (e) { notify(e.message, true); });
	},

	why: function () {
		return call(['why']).then(function (w) {
			const report = 'NetLine VPN (роутер)\nСервер: ' + w.label + '\nПричина: ' + w.reason + '\nСообщение: ' + w.error + '\n' +
				(w.steps || []).map(function (x) { return '— ' + x.name + ': ' + x.error; }).join('\n') + '\n\nЖурнал:\n' + (w.log || '—');
			ui.showModal('Почему не удалось подключиться', [
				E('p', { style: 'font-size:1.15em;font-weight:650;color:#F87171' }, w.reason),
				w.reason !== w.error ? E('p', { 'class': 'nl-muted' }, w.error) : '',
				(w.steps || []).length ? E('ul', { 'class': 'nl-hints nl-muted' }, w.steps.map(function (x) { return E('li', {}, [E('b', {}, x.name + ': '), x.error]); })) : '',
				E('div', { 'class': 'nl-title' }, 'Что можно сделать'),
				E('ul', { 'class': 'nl-hints' }, w.hints.map(function (h) { return E('li', {}, h); })),
				E('details', {}, [E('summary', { style: 'cursor:pointer' }, 'Подробности для специалиста'), E('pre', { 'class': 'nl-log' }, w.log || 'Журнал пуст')]),
				E('div', { 'class': 'right', style: 'margin-top:12px' }, [
					E('button', { 'class': 'cbi-button', click: function () {
						if (navigator.clipboard) navigator.clipboard.writeText(report).then(function () { notify('Отчёт скопирован'); });
					} }, 'Скопировать отчёт'), ' ',
					E('button', { 'class': 'cbi-button cbi-button-neutral', click: ui.hideModal }, 'Закрыть')
				])
			]);
		}).catch(function (e) { notify(e.message, true); });
	},

	renderWarn: function () {
		const c = this.st.conflicts || [];
		dom.content(this.warnBox, c.length ? E('div', { 'class': 'nl-card nl-warn' }, [
			E('b', {}, 'Сейчас работает: ' + c.join(', ') + '. '),
			'Две VPN-службы на роутере мешают друг другу — выключите лишнюю в «Службах» (или командой /etc/init.d/<служба> stop и disable).'
		]) : '');
	},

	// ───────── серверы ─────────

	renderList: function () {
		const st = this.st, sel = st.selected || {}, self = this;
		const busy = (st.status || {}).state === 'connecting';
		const items = [];
		const row = function (active, onPick, children, onDelete) {
			const r = E('div', { 'class': 'nl-row' + (active ? ' nl-active' : ''), click: function (ev) {
				if (ev.target.closest('.nl-x') || busy) return;
				onPick();
			} }, [E('input', { type: 'radio', name: 'nl-sel', checked: active ? '' : null, disabled: busy ? '' : null })].concat(children));
			if (onDelete) r.appendChild(E('button', { 'class': 'nl-x', title: 'Удалить', click: onDelete }, '×'));
			return r;
		};
		const nodeRow = function (n, removable) {
			const active = sel.id === n.id || (!sel.id && !sel.auto && !sel.builtin && st.current === n.name);
			return row(active, function () { self.select('node', n.id); }, [
				E('span', { 'class': 'nl-badge' }, String(n.proto || '').toUpperCase()),
				E('span', { 'class': 'nl-name', title: n.host + ':' + n.port }, nameNodes(n.name))
			], removable ? function () { self.remove(n); } : null);
		};

		items.push(E('div', { 'class': 'nl-title' }, 'Добавить сервер или подписку'));
		const ta = E('textarea', { placeholder: 'vless://…  или адрес подписки https://…  (можно несколько ссылок, по одной в строке)', spellcheck: 'false' });
		items.push(E('div', { 'class': 'nl-add' }, [ta, E('button', { 'class': 'cbi-button cbi-button-add', click: ui.createHandlerFn(this, function (ev) {
			return this.add(ta.value).then(function (ok) { if (ok) ta.value = ''; });
		}) }, 'Добавить')]));

		st.subs.forEach(function (s) {
			const info = [s.nodes.length + ' серв.', ago(s.updated)];
			if (s.info && s.info.total) info.push('трафик ' + bytes(s.info.upload + s.info.download) + ' из ' + bytes(s.info.total));
			if (s.info && s.info.expire) info.push('до ' + new Date(s.info.expire * 1000).toLocaleDateString('ru-RU'));
			items.push(E('div', { 'class': 'nl-sub-head' }, [
				E('span', { 'class': 'nl-name' }, nameNodes(s.name)),
				E('span', { 'class': 'nl-muted' }, info.join(' · ')),
				E('button', { 'class': 'cbi-button', click: ui.createHandlerFn(self, 'updateSub', s) }, 'Обновить'),
				E('button', { 'class': 'cbi-button cbi-button-remove', click: ui.createHandlerFn(self, 'removeSub', s) }, 'Удалить')
			]));
			if (s.nodes.length > 1) {
				items.push(row(sel.auto === s.id, function () { self.select('auto', s.id); }, [
					E('span', { 'class': 'nl-badge' }, 'АВТО'), E('span', { 'class': 'nl-name' }, 'Самый быстрый из подписки')
				]));
			}
			s.nodes.forEach(function (n) { items.push(nodeRow(n, false)); });
		});
		if (st.nodes.length) {
			items.push(E('div', { 'class': 'nl-title' }, st.subs.length ? 'Свои серверы' : 'Серверы'));
			st.nodes.forEach(function (n) { items.push(nodeRow(n, true)); });
		}
		items.push(E('div', { 'class': 'nl-title' }, 'Без своего сервера'));
		items.push(row(sel.builtin === 'warp', function () { self.select('builtin', 'warp'); }, [
			E('span', { 'class': 'nl-badge' }, 'WARP'),
			E('span', { 'class': 'nl-name' }, ['Cloudflare WARP ', E('span', { 'class': 'nl-muted' }, '— бесплатно, заблокированные сайты; страна не меняется')])
		]));
		items.push(row(sel.builtin === 'dpi', function () { self.select('builtin', 'dpi'); }, [
			E('span', { 'class': 'nl-badge' }, 'DPI'),
			E('span', { 'class': 'nl-name' }, ['Обход блокировок ', E('span', { 'class': 'nl-muted' }, '— без сервера: YouTube и заблокированные сайты')])
		]));
		if (st.warp && st.warp.registered) {
			items.push(E('div', { 'class': 'nl-muted', style: 'margin:4px 10px' }, ['WARP зарегистрирован. ',
				E('button', { 'class': 'nl-link', click: ui.createHandlerFn(this, 'warpReset') }, 'Новая регистрация')]));
		}
		if (!st.xray) {
			items.push(E('p', { 'class': 'nl-muted', style: 'margin-top:12px' },
				'Серверы с XHTTP, mKCP и VLESS Encryption работают через ядро Xray: установите пакет xray-core (Система → Программное обеспечение).'));
		}
		dom.content(this.listBox, items);
	},

	add: function (text) {
		text = String(text || '').trim();
		if (!text) { notify('Вставьте ссылку или адрес подписки', true); return Promise.resolve(false); }
		return call(['add', text]).then(L.bind(function (r) {
			if (r.needAuth) return this.addOvpn(text);
			notify(r.message || 'Добавлено');
			return this.reload().then(function () { return true; });
		}, this)).catch(function (e) { notify(e.message, true); return false; });
	},

	addOvpn: function (text) {
		const self = this;
		const name = E('input', { 'class': 'cbi-input-text', placeholder: 'Название' });
		const user = E('input', { 'class': 'cbi-input-text', placeholder: 'Логин' });
		const pass = E('input', { 'class': 'cbi-input-password', type: 'password', placeholder: 'Пароль' });
		return new Promise(function (resolve) {
			ui.showModal('OpenVPN: логин и пароль', [
				E('p', {}, 'Сервер просит логин и пароль.'), name, E('br'), user, E('br'), pass,
				E('div', { 'class': 'right', style: 'margin-top:12px' }, [
					E('button', { 'class': 'cbi-button', click: function () { ui.hideModal(); resolve(false); } }, 'Отмена'), ' ',
					E('button', { 'class': 'cbi-button cbi-button-positive', click: function () {
						ui.hideModal();
						call(['add', text, name.value, user.value, pass.value]).then(function (r) {
							notify(r.message || 'Добавлено');
							self.reload().then(function () { resolve(true); });
						}).catch(function (e) { notify(e.message, true); resolve(false); });
					} }, 'Добавить')
				])
			]);
		});
	},

	select: function (kind, id) {
		const go = L.bind(function () {
			return call(['select', kind, id]).then(L.bind(this.reload, this)).catch(function (e) { notify(e.message, true); });
		}, this);
		if (kind === 'builtin' && id === 'warp' && !this.st.warp.accepted) return this.warpConsent(go);
		return go();
	},

	remove: function (n) {
		if (!window.confirm('Удалить сервер «' + n.name + '»?')) return;
		return call(['remove', n.id]).then(L.bind(this.reload, this)).catch(function (e) { notify(e.message, true); });
	},

	removeSub: function (s) {
		if (!window.confirm('Удалить подписку «' + s.name + '» и все её серверы?')) return;
		return call(['remove-sub', s.id]).then(L.bind(this.reload, this)).catch(function (e) { notify(e.message, true); });
	},

	updateSub: function (s) {
		return call(['update', s.id]).then(L.bind(function (r) {
			notify('Подписка обновлена');
			return this.reload();
		}, this)).catch(function (e) { notify(e.message, true); });
	},

	warpReset: function () {
		if (!window.confirm('Зарегистрировать устройство в Cloudflare WARP заново при следующем подключении?')) return;
		return call(['warp-reset']).then(L.bind(this.reload, this)).catch(function (e) { notify(e.message, true); });
	},

	warpConsent: function (after) {
		const self = this;
		ui.showModal('Cloudflare WARP', [
			E('p', {}, 'Бесплатная сеть Cloudflare: открывает заблокированные сайты без своего VPN-сервера. Регистрация анонимная, ничего вводить не нужно.'),
			E('ul', { 'class': 'nl-hints' }, [
				E('li', {}, 'Страна для сайтов остаётся вашей: сервисы, которые сами закрыты для России (ChatGPT, Spotify и др.), так не откроются — для них нужен свой сервер.'),
				E('li', {}, 'Трафик идёт через Cloudflare. Российские сайты — напрямую, если это включено в настройках.'),
				E('li', {}, 'У некоторых провайдеров WARP заблокирован — тогда программа скажет об этом.')
			]),
			E('p', { 'class': 'nl-muted' }, ['Подключаясь, вы принимаете ', E('a', { href: TERMS, target: '_blank', rel: 'noreferrer' }, 'условия Cloudflare'), '.']),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'cbi-button', click: ui.hideModal }, 'Отмена'), ' ',
				E('button', { 'class': 'cbi-button cbi-button-positive', click: function () {
					ui.hideModal();
					call(['set', 'warpAccepted', '1']).then(function () { self.st.warp.accepted = true; return after(); })
						.catch(function (e) { notify(e.message, true); });
				} }, 'Принимаю')
			])
		]);
	},

	// ───────── настройки ─────────

	renderSettings: function () {
		const s = this.st.settings || {}, self = this;
		const ru = E('input', { type: 'checkbox', checked: s.ruDirect ? '' : null, change: function () {
			call(['set', 'ruDirect', this.checked ? '1' : '0']).then(L.bind(self.reload, self)).catch(function (e) { notify(e.message, true); });
		} });
		dom.content(this.settingsBox, [
			E('div', { 'class': 'nl-title' }, 'Настройки'),
			E('label', { 'class': 'nl-check' }, [ru, E('span', {}, [E('b', {}, 'Российские сайты — напрямую'), E('br'),
				E('span', { 'class': 'nl-muted' }, 'Госуслуги, банки и другие сайты в зоне .ru открываются без VPN — быстрее и без капчи.')])]),
			E('p', { 'class': 'nl-muted', style: 'margin-top:14px' },
				'VPN работает для самого роутера и всех устройств в его сети. Если VPN был включён, после перезагрузки роутера он включится сам. ' +
				'Подписки обновляются автоматически.'),
			E('button', { 'class': 'cbi-button', click: ui.createHandlerFn(this, 'showLog') }, 'Журнал')
		]);
	},

	showLog: function () {
		return call(['log']).then(function (r) {
			ui.showModal('Журнал NetLine VPN', [
				E('pre', { 'class': 'nl-log' }, r.log || 'Журнал пуст'),
				E('div', { 'class': 'right' }, [E('button', { 'class': 'cbi-button', click: ui.hideModal }, 'Закрыть')])
			]);
		}).catch(function (e) { notify(e.message, true); });
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
