/*
 * NetLine VPN — понятное объяснение, почему не удалось подключиться.
 * По тексту ошибки и журналу ядер подбирает причину и что можно сделать.
 */
(function (root) {
  'use strict';

  const R = [
    { re: /address already in use|only one usage of each socket/, reason: 'Порт занят другой программой',
      hints: ['Закройте другие VPN-клиенты (Hiddify, v2rayN, Clash и т. п.) и подключитесь снова', 'Если не помогло — перезапустите компьютер'] },
    { re: /пароль[^\n]*не введён/, reason: 'Не введён пароль администратора',
      hints: ['Для режима VPN система просит пароль администратора — введите его при подключении',
        'На Steam Deck пароля сначала нет: задайте его в режиме рабочего стола — Konsole, команда passwd',
        'Или включите в настройках режим «Системный прокси»: он работает без пароля'] },
    { re: /нет разрешения на vpn|android не разрешил vpn/, reason: 'Android не дал разрешение на VPN',
      hints: ['Нажмите «Подключить» ещё раз и разрешите VPN', 'Если включён «Постоянный VPN» другого приложения — отключите его в настройках Android'] },
    { re: /operation not permitted|permission denied|access is denied|нет прав/, reason: 'Не хватило прав, чтобы включить VPN',
      hints: ['Переустановите программу — установщик выдаёт ядру нужные права', 'Или включите в настройках режим «Системный прокси»'] },
    { re: /certificate has expired|not yet valid|clock|время на устройстве/, reason: 'Похоже, на устройстве неверные дата или время',
      hints: ['Включите автоматическую установку даты, времени и часового пояса', 'Если время верное — у сервера просрочен сертификат: сообщите владельцу сервера'] },
    { re: /reality[^\n]*(verif|invalid|fail|handshake|mismatch)|(verif|invalid)[^\n]*reality/, reason: 'Не подошли настройки REALITY',
      hints: ['В ссылке неверный открытый ключ (pbk), shortId или имя сайта (sni)', 'Возьмите у владельца сервера свежую ссылку или обновите подписку'] },
    { re: /x509|certificate|tls: failed to verify|unknown authority|bad certificate/, reason: 'Сервер показал неподходящий сертификат',
      hints: ['В ссылке неверное имя сервера (sni)', 'Если у сервера свой сертификат — нужна ссылка с параметром insecure=1 (allowInsecure)', 'Иногда так выглядит подмена соединения провайдером — попробуйте другой сервер'] },
    { re: /authentication failed|unable to authenticate|auth(entication)? (failed|error)|invalid user|wrong password|bad password|407 proxy|401 unauthorized|не принял логин/, reason: 'Сервер не принял логин, пароль или ключ',
      hints: ['Проверьте логин и пароль (ключ, UUID) в ссылке', 'Подписка могла закончиться — обновите её или продлите у продавца'] },
    { re: /no such host|server misbehaving|не удалось найти сервер|name not resolved|getaddrinfo/, reason: 'Не удалось найти адрес сервера',
      hints: ['Проверьте адрес сервера в ссылке', 'Проверьте, работает ли интернет без VPN'] },
    { re: /network is unreachable|no route to host|host is down|network unreachable|нет доступа к сети/, reason: 'Нет доступа к сети',
      hints: ['Проверьте, работает ли интернет без VPN', 'Если интернет есть — сервер недоступен из вашей сети'] },
    { re: /connection refused|actively refused|отказал в соединении/, reason: 'Сервер отказал в соединении',
      hints: ['На этом адресе и порту не работает VPN: проверьте порт в ссылке', 'Служба VPN на сервере остановлена — сообщите владельцу сервера'] },
    { re: /connect-ip: timeout|no recent network activity|handshake did not complete|handshake timeout/, reason: 'Сервер не ответил на рукопожатие',
      hints: ['Провайдер может блокировать этот протокол (часто — UDP, QUIC, WireGuard) — попробуйте другой сервер или протокол', 'Проверьте, работает ли интернет без VPN'] },
    { re: /connection reset|forcibly closed|unexpected eof|\beof\b|broken pipe|closed by the remote|reset by peer/, reason: 'Сервер оборвал соединение',
      hints: ['Неверный ключ, UUID или пароль — возьмите свежую ссылку', 'Подписка могла закончиться — обновите её', 'Провайдер может мешать этому протоколу — попробуйте другой сервер или протокол'] },
    { re: /i\/o timeout|timed out|timeout|deadline exceeded|не ответил вовремя|не ответило вовремя|нет ответа/, reason: 'Сервер не отвечает',
      hints: ['Сервер выключен или в ссылке неверный адрес или порт', 'Провайдер может блокировать этот сервер — попробуйте другой сервер, протокол или Cloudflare WARP', 'Проверьте, работает ли интернет без VPN'] },
    { re: /не пропускает трафик/, reason: 'Через сервер не открываются сайты',
      hints: ['Ссылка устарела или с ошибкой — возьмите свежую или обновите подписку', 'Попробуйте другой сервер'] },
    { re: /неожиданно завершилось|panic:|fatal/, reason: 'Ядро VPN остановилось с ошибкой',
      hints: ['Подключитесь ещё раз', 'Если повторяется — скопируйте отчёт и отправьте разработчику'] }
  ];

  function clean(text) {
    return String(text || '').replace(/\u001b\[[0-9;]*m/g, '');
  }

  /** Строки последнего подключения из журнала (на компьютере журнал общий для всех подключений) */
  function lastSession(log, max) {
    const lines = clean(log).split(/\r?\n/).filter(function (l) { return l.trim(); });
    let from = 0;
    for (let i = lines.length - 1; i >= 0; i--) { if (/^=====/.test(lines[i])) { from = i; break; } }
    const out = lines.slice(from);
    return out.slice(Math.max(0, out.length - (max || 60))).join('\n');
  }

  /**
   * @param o { error, log, warp: bool, steps: [{ name, error }] }
   * @returns { reason, hints: [] }
   */
  function explain(o) {
    const err = clean(o.error);
    const steps = o.steps || [];
    if (/cloudflare/i.test(err) && /регистр/i.test(err)) {
      return { reason: err, hints: ['Попробуйте подключиться через несколько минут', 'Или подключитесь из другой сети (мобильный интернет, другой Wi-Fi)'] };
    }
    // ищем по ошибке, шагам и журналу последнего подключения; правила идут от точных к общим
    const text = [err].concat(steps.map(function (s) { return clean(s.error); }), [lastSession(o.log, 80)]).join('\n').toLowerCase();
    let hit = null;
    for (let i = 0; i < R.length && !hit; i++) { if (R[i].re.test(text)) hit = R[i]; }
    if (o.warp) {
      return {
        reason: hit ? 'Cloudflare WARP недоступен: ' + hit.reason.charAt(0).toLowerCase() + hit.reason.slice(1) : 'Cloudflare WARP недоступен в этой сети',
        hints: ['Провайдер может блокировать WARP — попробуйте позже или из другой сети (мобильный интернет, другой Wi-Fi)',
          'Попробуйте «Обход блокировок» — он работает без сервера', 'Надёжнее всего — свой сервер или подписка VLESS']
      };
    }
    if (hit) return { reason: hit.reason, hints: hit.hints.slice() };
    return { reason: err || 'Не удалось подключиться', hints: ['Попробуйте другой сервер', 'Скопируйте отчёт и отправьте владельцу сервера или разработчику'] };
  }

  const api = { explain: explain, lastSession: lastSession };
  root.NLDiag = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : this);
