# v0.4.7 Preview · исправление Fail2ban-регрессии v0.4.6

Причина: v0.4.6 передавал официальному установщику 3x-ui `XUI_ENABLE_FAIL2BAN=false`; установщик сохранял opt-out в `/etc/default/x-ui`, а SECURITY вызывал `x-ui setup-fail2ban`, который уважал сохранённый opt-out. Штатный jail `3x-ipl` не создавался, и ACCEPTANCE падал на проверке jail. Исправление: установка панели идёт с `SELFSNI_DEFER_FAIL2BAN=1` и без `XUI_ENABLE_FAIL2BAN` в окружении, SECURITY вызывает `setup-fail2ban --enable` из закреплённого vendor CLI, а поздний resume с SECURITY/ACCEPTANCE проверяет `sshd` и `3x-ipl` и восстанавливает отсутствующий jail до acceptance.

[CI run 49391196507](https://github.com/DaMistic727/Bob-auto-xray/actions/runs/49391196507) на Ubuntu 24.04 amd64: 594 unit-теста на Python 3.10 и 3.12 (один пропуск), real Nginx, закреплённая 3x-ui API/GeoData и TLS-подписки, пакетный Certbot Ubuntu 24.04/26.04, ShellCheck и две воспроизводимые сборки. Новый реальный тест Fail2ban установил fail2ban и iptables на одноразовый runner и прошёл сценарии: чистый SECURITY без сохранённого выбора 3x-ui, создание `sshd` и `3x-ipl`, повтор без изменений, сохранение `/etc/fail2ban/jail.local` и стороннего `jail.d`, opt-out v0.4.6 с последующим восстановлением, прерванная генерация файлов `3x-ipl`, `XUI_ENABLE_FAIL2BAN=true` и неизменность правил iptables без timestamp и counters.

**NOT TESTED:** чистая установка, reboot и живой сценарий v0.4.6 → v0.4.7 на реальной VPS; CI использует одноразовый Ubuntu runner, а не VPS. Linux arm64 в runtime, внешний аутентифицированный REALITY/Vision и живой трафик через WARP этой сборкой также не проверялись.

# v0.4.6 Preview · 3X-UI v3.12.0 и Xray-core v26.11.9

[CI обновления зависимостей (#33)](https://github.com/DaMistic727/Bob-auto-xray/actions/runs/46621001097) использовал официальные закреплённые бинарники на Ubuntu amd64. На Python 3.10 и 3.12 прошли по 585 unit-тестов (один пропуск), интеграция Nginx 10/10, реальное сохранение и чтение конфигурации в режимах `install`, `adopt` и `skip`, проверка loopback-сокетов, REALITY TLS fallback, GeoData, фильтрация спонсоров, Happ/INCY и чтение настроек для позднего resume. Прошли проверки Certbot на Ubuntu 24.04/26.04, ShellCheck и воспроизводимая сборка.

SHA-256 официальных архивов сверены для amd64 и arm64. Остаются непроверенными чистая установка и reboot на VPS, Linux arm64 в runtime, внешний аутентифицированный REALITY/Vision и живой трафик через WARP, обновление GeoData по расписанию.

# v0.4.5 Preview · установка на уже настроенную VPS

Состав: v0.4.4 + #31. Воспроизведённый сбой — `Existing non-SSH UFW rules` на preflight. Причина доказана по коду и тестом: `check_ufw_rules()` сравнивала каждую строку `-A ufw-user-input` с одним шаблоном `-p tcp --dport N -j ACCEPT` и отвергала в том числе строки, которые пишет сам `ufw` для `allow 22`, `allow OpenSSH`, `limit ssh`. Форматы правил VPS-Server-Menu (`ufw allow|deny P/tcp`, `P/udp`, `P`; Hysteria: 80/tcp, 443/tcp, UDP-порт; MTProxy: TCP-порт) проверены по его исходникам.

**Проверено тестами (unit/integration на моделях, без VPS):** полный unittest — 586 тестов, из них 99 новых:

- `tests/test_firewall.py` — разбор форматов `user.rules`/`user6.rules` (включая цепочки `ufw6-*`, multiport, диапазоны, `limit`, комментарии приложений, log-правила); совместимые правила; конфликты (DENY и `limit` на 80/443, DENY на SSH, «allow all», диапазон и интерфейс с маршрутом по умолчанию поверх внутренних портов, не поддающиеся оценке правила); порядок правил; `IPV6=no`; нестандартный SSH-порт, сессия вне разрешённых адресов, DENY на адрес активной сессии, IPv6-сессия; подтверждения (службы под default deny, политика исходящих, Docker, DHCP); закрытость внутренних портов; этап FIREWALL на модели `ufw` (`tests/ufw_model.py`): чистый хост, повтор без изменений, сохранность чужих правил, откат после сбоя каждой команды и после Ctrl+C, неподтверждённый результат, неудачный откат, конфликт и неутверждённое изменение, обнаруженные в момент применения.
- `tests/test_preflight_compat.py` — preflight целиком на модели хоста: чистая Ubuntu 24.04/26.04 (без UFW и с ненастроенным UFW), read-only, локальные и публичные сторонние службы, реальный конфликт портов, активный UFW с безопасными и с конфликтующими правилами, остаточные файлы правил без пакета `ufw`, выбор внутренних портов вне открытых диапазонов, `jail.local`, пустой каталог state, отказ источника публичного IPv4, выбор PHP-FPM; подтверждение (yes/no, без терминала, `--domain`, повтор при resume); `main()`: отказ не оставляет state, журнал `preflight.log` (`0600`, без секретов, не через symlink, не без root), `--preflight-only` ничего не пишет; resume с этапа FIREWALL и отказ для неповторяемых этапов; допуск сторонних служб проверкой IPv6.
- Изменены существующие тесты: модели хоста отвечают на новый read-only запрос `ss -lnup`; ожидаемые тексты отказов переведены на новые сообщения; `test_firewall_never_allows_internal_port` работает на модели `ufw` с прежними утверждениями; в позднем resume правило для постороннего порта 8080 больше не отказ (добавлен отдельный тест), вместо него отказом проверяются правило на порт панели, диапазон в `user6.rules` и DENY 443. Проверки безопасности не ослаблены: acceptance и Doctor дополнительно ловят диапазоны и «allow all».
- Проверка тестов мутациями: 21 намеренный дефект в `firewall.py`, `provision.py` и `doctor.py` (нет отката, нет повторной оценки, нет проверки занятых портов, нет подтверждения, FIREWALL не повторяется при resume, не учитывается порядок правил, не читаются `ufw6-*` и т. д.); 20 обнаружены, оставшийся эквивалентен (проверка symlink дублируется `O_NOFOLLOW`).
- `python -m compileall -q src tools tests`, `bash -n install.sh`, воспроизводимая сборка `tools/release.py` — без ошибок.
- CI и Release workflow v0.4.5: unittest на Python 3.10 и 3.12, настоящий Nginx, закреплённая 3x-ui v3.11.0, пакетный Certbot Ubuntu 24.04/26.04, ShellCheck, две воспроизводимые сборки. Это проверки кода и сборки, а не установки на сервер.

**NOT TESTED — нужен VPS E2E** (Ubuntu 24.04 и 26.04):

1. Форматы реального `ufw` 0.36: файлы после `ufw allow 22`, `allow OpenSSH`, `limit ssh`, `allow 80,443/tcp`, `allow in on <iface>`, `allow from <ip>`, `deny …`, `reject …`, log-правил — сверить с моделью `tests/ufw_model.py`; поведение `ufw allow P/tcp` при существующем `limit`/`deny` того же порта («Rule updated»).
2. Преднастроенная VPS: активный UFW с правилами VPS-Server-Menu, Fail2ban с `jail.local`, сторонняя служба на публичном порту (TCP и WireGuard/UDP) — установка до `HEALTHY_LOCAL`, чужие правила и службы без изменений, SSH на нестандартном порту не прерывается, после reboot всё на месте.
3. Запрос подтверждения в реальном терминале при `curl … | bash` (чтение `/dev/tty`) и отказ при `--domain`.
4. Откат FIREWALL на реальном `ufw` (`ufw delete allow P/tcp`, `ufw disable`) и resume с этапа FIREWALL.
5. `/proc/net/route` и `/proc/net/ipv6_route` на реальных VPS (определение публичного интерфейса), вывод `ss -H -lnup`.
6. Внешняя проверка закрытости внутренних портов на преднастроенной VPS; Doctor на установленных ранее нодах (новая проверка диапазонов).

# v0.4.4 Preview · TCP BBR/FQ и swap необязательны

Состав: v0.4.3 + #30. v0.4.3 останавливалась на preflight с `TCP BBR/FQ is already configured in a foreign persistent sysctl file`. Причина подтверждена по исходникам VPS-Server-Menu: `enable_bbr` дописывает `fq`/`bbr` в `/etc/sysctl.conf`. По тем же исходникам найдена следующая остановка: чужой `/swapfile` размером не 2 ГиБ. BBR/FQ (`managed`/`external`/`skipped`) и swap (`external`/`skipped`) теперь best effort, как IPv6.

Проверки: полный unittest (487) с регрессионными тестами BBR/swap — точные строки меню, конфликт, контейнер, ядро без BBR, откат, неудачный откат, Ctrl+C, swap меню на 1 ГиБ — и сценарием установщика на хосте, где IPv6, BBR и swap настроены VPS-Server-Menu (до `HEALTHY_LOCAL`); CI на Python 3.10/3.12, real Nginx, закреплённая 3x-ui, пакетный certbot 24.04/26.04, ShellCheck, воспроизводимая сборка. **NOT TESTED:** VPS E2E этой сборки (включая ноду с VPS-Server-Menu), Ubuntu 24.04, arm64.

# v0.4.3 Preview · IPv6 best effort, Xray 26.10.31, resume после SECURITY

Состав: v0.4.2 + изменения #25–#28 из [CHANGELOG](../CHANGELOG.md#v043--2026-11-04--preview):
- IPv6 в режиме best effort (`managed`/`external`/`skipped`) и проверка доступности служб через IPv6;
- Xray-core v26.10.31;
- resume после сбоя на этапе SECURITY и изолированная проверка продления сертификата;
- повтор при «Service busy» от Let’s Encrypt;
- короткая команда установки.

Причина остановки v0.4.2 на `Foreign persistent IPv6 sysctl assignment` подтверждена по исходникам VPS-Server-Menu: `ipv6-menu` пишет в `/etc/sysctl.conf` совпадающие значения `disable_ipv6 = 1`.

Проверки: полный unittest (466) с регрессионными тестами IPv6 по всем трём режимам, rollback, IPv6 SSH, повторной установке, resume и Doctor; CI на Python 3.10/3.12, real Nginx, закреплённая 3x-ui v3.11.0, пакетный certbot Ubuntu 24.04/26.04, ShellCheck, воспроизводимая сборка. **NOT TESTED:**
- VPS E2E этой сборки: чистая установка, нода с IPv6, отключённым через VPS-Server-Menu (до и после reboot), resume после реального прерывания;
- реальный staging/production Let’s Encrypt с Xray 26.10.31;
- Ubuntu 24.04, arm64.

# v0.4.2 Preview · исправление `bob admin`

Состав: v0.4.1 + исправление проверки клиента admin в runtime Xray (`selfsni.cli`). Причина доказана на закреплённом архиве 3x-ui v3.11.0: каталоги `x-ui/` и `x-ui/bin/` в нём принадлежат uid 1001, официальный установщик распаковывает его `tar` от root с сохранением владельца, а CLI требовал root-владельца каталогов пути. Provision, Doctor и конфигурация VPN не менялись.

Проверки: регрессионные `RuntimeAdminTests` в `tests/test_cli.py` (владелец каталогов как в архиве, строгий `state.json`, PASS/WARN/UNKNOWN, повреждённый/отсутствующий/небезопасный runtime, symlink, нет доступа); `tools/test_client_api.py` в CI — `bob admin` на настоящем `config.json` закреплённой 3x-ui v3.11.0 (PASS, без admin — WARN); полный unittest, ShellCheck, воспроизводимая сборка; обновление CLI v0.4.1 → этот код существующим `cli-upgrade` (симуляция). **NOT TESTED:** запуск на реальной VPS.

## Матрица и ссылки на доказательства

Исторические результаты ниже относятся к указанным версиям и сценариям; они не подтверждают VPS E2E v0.4.5.

| Платформа / сценарий | Статус |
|---|---|
| v0.4.0 · Ubuntu 26.04.1 amd64, чистая ОС, новый WARP | Чистая установка, повтор, Doctor во всех режимах, внешний VLESS Vision/WARP/routing, восстановление клиента после рестарта Xray и reboot, IPv6 после reboot — [E2E-V040.md](E2E-V040.md). Ubuntu 22.04/24.04, `--no-warp`/`--adopt-warp` этой сборки NOT TESTED |
| v0.3.6 | Локальные тесты, real Nginx и pinned 3x-ui API в CI; VPS clean install/reboot NOT TESTED |
| v0.3.5 · сообщение владельца | Установка, HTTPS/443, Reality Vision, Happ/INCY, WARP и routing проверены владельцем. Это не E2E v0.3.6 и не подтверждение IPv6 persistence |
| v0.3.4 · исторический официальный WARP на Ubuntu 26.04.1 amd64 | Smoke E2E #1: чистая установка, новая регистрация, Certbot, REALITY Vision и on-host 27/27. Позднее IPv6 отключение проверено на уже установленной VPS до/после reboot; отдельная чистая установка с этим изменением не проверена |
| v0.2.0 · Ubuntu 24.04 amd64 + существующий WARP | Проверены установка через `--adopt-warp`, внешний клиент и reboot |
| v0.3.1 · Ubuntu 26.04.1 amd64, чистая ОС | Проверены установка всех VPN-компонентов, Target UI, новая регистрация WARP, внешний клиент и reboot |
| v0.3.3 · кандидат PR #6 на Ubuntu 26.04.1 amd64 | Проверены clean install, новая WARP-регистрация, BBR/FQ и TCP socket, Target UI, 26/26 on-host и 7/7 external checks до/после reboot; опубликованный архив v0.3.3 отдельно не разворачивался |
| Ubuntu 24.04 (текущая сборка); arm64 | Предусмотрены в коде; отдельное развёртывание не проверено. Ubuntu 22.04 не поддерживается и отклоняется preflight |
| Native Geodata Auto-Update · исторические проверки | Проверены 4 assets, UTC→03:00 МСК, hot reload, ошибка, rollback и reboot |
| Happ / INCY contracts · исторические проверки | Проверены реальные HTTP-ответы, Base64/JSON и deeplink |
| iOS Happ/INCY | **User-verified E2E: VPN connection, applied routing and WARP confirmed.** Физический iPhone, 18.10.2026 |
| Android | Пока не проверен |

CI выполняет статические проверки, unit/bootstrap-тесты и воспроизводимую сборку. Он **не заменяет** развёртывание на VPS. Подробные подтверждения: [v0.3.2 clean install + BBR + reboot](reference-v032-e2e.json), [REALITY Target API/DB/editor/runtime](reference-target-acceptance.json), [обезличенный API/runtime snapshot](reference-config-redacted.json), [native geodata E2E](reference-geodata-acceptance.json), [on-host E2E](reference-onhost-acceptance.json), [внешний клиент](reference-external-acceptance.json). Ранние результаты Ubuntu 24.04 сохранены отдельно в [истории](history/README.md).

# v0.4.1 Preview · меню `bob`

Состав: v0.4.0 + read-only меню и команды `bob` (`selfsni.cli`) и обновление только CLI `install.sh cli-upgrade` (`selfsni.cli_install`). Provision, Doctor, шаблоны и конфигурация VPN не менялись; в `provision` изменена только раскладка устанавливаемого CLI (VERSION, манифест, новый wrapper).

Unit-тесты: `tests/test_cli.py` (меню, подтверждение секретов, non-TTY, TERM=dumb/NO_COLOR, права root, symlink в пути и вместо файла, FIFO/hard link/каталог, повреждённый/незавершённый state, redaction, read-only `status` через Doctor, сводка acceptance без `reason`, побайтная совместимость `bob doctor` и exit codes 0–3) и `tests/test_cli_upgrade.py` (wrapper v0.4.0 побайтно, реальное дерево тега v0.4.0, свежая установка с манифестом, обновление v0.4.0 → новая версия с проверкой `bob doctor --json`, идемпотентность, `--check`, отказ для чужих/изменённых/symlink/writable файлов, откат при сбое проверки, staged-пакета и rename, отчёт о неудачном откате, lock установщика, запуск из установленной библиотеки, `install.sh cli-upgrade`).

**NOT TESTED** для этой сборки: VPS E2E (меню в реальном SSH-терминале, `cli-upgrade` на реальной ноде v0.4.0, чистая установка v0.4.1), Ubuntu 22.04/24.04, arm64. Ограничения v0.4.0 ниже сохраняются.

# v0.4.0 Preview · release candidate

Состав: main v0.3.8 + #17/#18, Bob Doctor (PR #11), 3x-ui v3.11.0 без спонсорских блоков (PR #19) и release-исправления: права каталога IPv6 drop-in (причина возврата IPv6 после reboot), разделение link-local/глобального IPv6 в Doctor, повторное применение IPv6-политики при resume, отказ preflight при работающем cloud-init.

Локально (macOS, Python 3.15): полный unittest, compileall, ShellCheck, `bash -n`, `git diff --check`, две детерминированные сборки release с совпадающим `SHA256SUMS`. Новые регрессии проверены в обе стороны: без исправления они падают. CI Python 3.10/3.12 (unittest, real Nginx harness, pinned 3x-ui v3.11.0 API/GeoData, официальный menu installer, ShellCheck, воспроизводимая сборка) привязан к SHA коммита в GitHub Actions.

VPS E2E на одноразовой Ubuntu 26.04.1 amd64: [E2E-V040.md](E2E-V040.md). **NOT TESTED** для этой сборки: Ubuntu 22.04/24.04, arm64, `--no-warp` и `--adopt-warp` (Doctor в этих режимах проверен на `4428fd8`), resume после реального прерывания с reboot (путь `ipv6.configure` проверен отдельно), продление сертификата, мобильные клиенты, внешняя изоляция внутренних портов из независимой сети.

# v0.3.8 · rolling official menu

Локальный unittest Python 3.12: 189 tests, 188 PASS / 1 macOS refusal SKIP. Git fixtures проверяют main/upstream, свежую установку, повтор, FF, ahead/diverged отказ, dirty/corrupt/symlink/origin/command conflicts, network error и несовместимый CLI. Прежние WARP JSON/exit/health/install/adopt/skip regressions сохранены.

CI дополнительно выполняет tools/test_menu_latest.py: настоящий официальный installer в temporary target/bin/bashrc без APT, затем точное условие пункта 9 с временным локальным origin. Проверяются current → behind → fast-forward → current, main tracking origin/main, symlinks и неизменный bashrc. В лог выводится фактический официальный SHA; это проверка этой ревизии, а не гарантия будущей main. Остальные Nginx, pinned 3x-ui, syntax/security/reproducible checks сохранены.

VPS, SSH, production WARP install, deploy/reboot не выполнялись. Изолированный installer/updater test не заменяет реальный VPS E2E.

> VPS-Server-Menu (с v0.3.8): только актуальная официальная `Diman6267/VPS-Server-Menu/main`, разрешённая при установке. Статического menu pin больше нет. Оригинальный installer создаёт команды; main tracking origin/main сохраняет штатный updater (пункт 9). Фактическая ревизия и время находятся в root-only state `menu_revision`. Dirty/diverged/неизвестный checkout отклоняется без reset/clean; старый detached checkout автоматически не мигрирует. Xray/3x-ui/GeoData/routing остаются закреплёнными. Будущая main может оказаться несовместимой: Bob прекращает установку, не откатываясь скрыто к старому pin.

# v0.3.7 Preview · subscription consolidation

Проверки: unittest Python 3.10/3.12 в Ubuntu CI, real Nginx HTTPS upstream harness, pinned 3x-ui/Xray API и TLS subscription/browser assets harness; локальный полный Python 3.12 suite, compileall, Bash/ShellCheck, diff/secret audit и две независимые сборки Python 3.12/3.15. Фактические CI результаты привязаны к SHA тега в GitHub Actions, а не к истории v0.3.6.

Unit/security tests покрывают новый/legacy URL, разные секретные пути, конфликты портов, неверный subListen/TLS/URI readback, публичные IPv4/IPv6/duplicate listeners и UFW rule. Nginx проверяет GET/HEAD, query encoding, User-Agent/headers, spoofing, traversal, ошибки hostname/trust/backend и независимость панели. Pinned harness проверяет реальные Happ/INCY и HTML assets на HTTPS backend и через production Nginx Unix-socket proxy.

VPS/SSH/install/reboot не выполняются. Внешний Xray fallback → Unix socket полный E2E новой версии, реальные приложения, Certbot renewal, WARP на VPS и reboot/IPv6 persistence **NOT TESTED**. Loopback CI не доказывает внешнюю доступность.

Ручной E2E владельца после установки: проверить exit 0/HEALTHY_LOCAL; оба внутренних sockets только 127.0.0.1; UFW только SSH/80/443; подписки admin на https://domain/<sub-secret>/<subId> без порта в Happ/INCY; browser HTML и JS/CSS; panel login/API/WebSocket/logout и decoy; внешний Vision/Firefox/Target/xver, DIRECT/WARP/BLOCK/ads; сохранность admin после E2E; Certbot/GeoData/BBR/swap; повторить после reboot и проверить IPv6 на каждом интерфейсе. Не публиковать UUID/subId и секретные URLs в общих логах.

---

# v0.3.6 Preview · область проверки

v0.3.6 содержит ровно три изменения поведения: remark `vless by bob`, глобальная серверная category-ads-all и автоматически созданный постоянный VPN-клиент admin. Подробности и фактические результаты: [V036-VALIDATION.md](V036-VALIDATION.md).

Владелец сообщил об успешных установке и работе v0.3.5 (HTTPS/443, Reality Vision, Happ/INCY, WARP и routing). Это исторический ручной результат v0.3.5; он не подтверждает v0.3.6, её reboot или IPv6 persistence.

Для v0.3.6 выполняются unittest/mock, реальный Nginx и временный pinned 3x-ui API harness в Ubuntu CI. Проверены категория в настоящем закреплённом GeoData, сохранение remark/routing/admin через API, idempotency/неоднозначные ответы и сохранность admin при E2E cleanup. Ни VPS, ни SSH, ни installer, ни deployment/reboot в ходе этой работы не используются.

**NOT TESTED:** чистая VPS-установка финального архива v0.3.6, внешний REALITY/Vision, реальные мобильные приложения, WARP install/adopt/skip на VPS, reboot/IPv6 persistence, Certbot renewal и сервисы после reboot. Существующие ограничения IPv6 не меняются.

При ручной проверке новой установки убедиться: inbound называется точно `vless by bob`; один VPN-клиент admin включён, Vision, limitIp/limitHwid/totalGB/expiryTime/reset=0; его UUID/subId корректны, подписки работают; реклама из category-ads-all идёт в blocked раньше WARP. После любого E2E постоянный admin и его параметры остаются на месте. Старые установки автоматически не мигрируют.

---

## История: отчёт о тестировании · v0.3.5 Preview · 31 октября 2026

## Финальный v0.3.5: область проверки

Новые проверки ограничены локальными unit/integration/mock, статическим анализом, release build и GitHub Actions. Ни SSH, ни VPS, ни installer на хосте разработки не использовались. PR #11/Bob Doctor не включён.

- Python unittest: API, bootstrap, TLS, exact path routing, panel security/UFW, WARP install/adopt/skip, routing, GeoData, BBR, swap и resume.
- IPv6 regression: повторная инициализация с перезаписью ens3, fail-closed verify, link-local, повторное применение, legacy rollback и чужой generation policy. [Причина, усиление и оставшийся риск](IPV6-PERSISTENCE.md).
- Ubuntu CI Python 3.10/3.12: весь unittest suite и настоящий Nginx proxy harness (7 групп), compileall, Bash syntax, ShellCheck, две сборки и SHA256.
- Release workflow повторяет unittest, Nginx, syntax, ShellCheck и воспроизводимость перед публикацией.

Точные результаты финального прогона записаны в [V035-VALIDATION.md](V035-VALIDATION.md). Workflow links доступны в GitHub Actions по SHA тега v0.3.5.

**NOT TESTED для финальной сборки:** clean install, reboot, фактическая IPv6 persistence, внешний REALITY/Vision и изоляция panel port, Certbot issue/renew, WARP install/adopt/skip на VPS, GeoData scheduled update/rollback на VPS, реальные Happ/INCY, SSH/UFW/Fail2ban и BBR/swap после reboot. Владелец проверит после публикации Preview. Исторический P1 IPv6 не объявляется устранённым; локальная модель не заменяет наблюдение реального networkd.

## Ручной E2E владельца

1. Чистая поддерживаемая Ubuntu, DNS A без AAAA: запустить versioned bootstrap v0.3.5; проверить exit 0, HEALTHY_LOCAL и root-only state/log/credentials. Повтор успешной установки должен безопасно отказаться, допустимый ранний resume сохраняет credentials.
2. HTTPS/443: `/` показывает заглушку, секретный URL открывает панель с действительным сертификатом, неизвестные пути дают 404. Login, CSRF, API, WebSocket и logout работают. Извне внутренний panel port недоступен; TCP connect без TLS/fingerprint не является доказательством.
3. В UI сохранить inbound и сравнить Target `/run/selfsni/nginx.sock`, xver=1, Vision, Firefox uTLS, Short ID. Проверить независимым внешним REALITY-клиентом.
4. Проверить Happ/INCY URL на отдельном порту, routing presets и реальные приложения. Проверить DIRECT/WARP/BLOCK: RU/UA/private/BitTorrent и AI/IP-check.
5. На отдельных чистых установках проверить WARP install/adopt/skip; adopt сохраняет регистрацию и настройки, skip не трогает WARP. Активный SOCKS5 только `127.0.0.1:40000`.
6. Проверить Certbot renewal, GeoData hot reload/rollback, UFW/Fail2ban. После reboot повторить SSH, HTTPS, panel, REALITY, subscriptions, routing и WARP.
7. Проверить IPv6 на **каждом** интерфейсе и отсутствие link-local, `tcp_congestion_control=bbr`, `default_qdisc=fq`, swap 2 GiB и `/etc/fstab`, если swap выбран. При IPv6 FAIL сохранить данные из IPV6-PERSISTENCE.md.

## Исторические проверки (не результаты v0.3.5)

Ниже сохранены прежние отчёты для их исходных ревизий; даже исторический PASS после reboot не отменяет позднее обнаруженный ens3 P1 и не подтверждает новый архив.

## v0.3.4 · Smoke E2E #1: официальный WARP

На чистой одноразовой Ubuntu 26.04.1 amd64 кандидат commit `1ecae2001fd101499996cf0bc931c25f5b4f85f6` прошёл read-only preflight и установку официального VPS-Server-Menu с новой регистрацией WARP. Подтверждены WARP HEALTHY, SOCKS5 `127.0.0.1:40000`, `warp=on`, прямой трафик `warp=off`, Certbot и настоящий сертификат, nginx, VLESS REALITY Vision, правила DIRECT/WARP/BLOCK и on-host acceptance **27/27**. Установщик завершился exit 0 со статусом `HEALTHY_LOCAL`. SHA256 тестового архива: `5974ad15b4972d04a30ef33bb7742b0899c7d1c095dfd3bc1341fe3b35bf0a73`. Владелец проекта дополнительно проверил VPN, WARP, скорость и маршрутизацию вручную.

Независимый автоматизированный внешний E2E именно этого smoke-кандидата и reboot непосредственно после его чистой установки не выполнялись. После smoke-теста добавлен IPv6-этап; его отдельные проверки описаны ниже. Smoke-результат не приписывается неизменённому финальному архиву.

## v0.3.4: persistent IPv4-only candidate

Кандидат PR #9 добавляет отдельный IPv6-модуль в этап BBR/FQ. Он записывает `/etc/sysctl.d/99-zz-bob-auto-xray-ipv6.conf` с `all=1`, `default=1` и per-interface glob, применяет sysctl сразу и устанавливает drop-in `/etc/systemd/network/10-netplan-ens3.network.d/99-zz-bob-auto-xray-ipv4-only.conf` с `LinkLocalAddressing=no` и `IPv6AcceptRA=no`. В общем случае имя drop-in берётся из активного netplan-файла интерфейса IPv4 SSH. Исходный netplan-файл, `/etc/sysctl.conf` и загрузчик не меняются. При ошибке оба файла и прежние значения sysctl восстанавливаются. `--preflight-only` остаётся read-only.

Локально прошли 115/115 Python tests, включая успешное применение, повтор, конфликтующие sysctl/networkd настройки, отказ sysctl/networkd, откат, IPv6 SSH и AAAA. `compileall` и `git diff --check` прошли. На одноразовой Ubuntu 26.04.1 amd64 read-only preflight перед применением подтвердил SSH по IPv4, отсутствие глобальных IPv6-адресов, отсутствие AAAA и чужих назначений, а также netplan-generated networkd файл для `ens3`.

Ранние reboot-пробы показали, что одних `all=1`, `default=1` недостаточно: `ens3` возвращался к `0`. Per-interface glob также не удержал `ens3`: после раннего `systemd-sysctl` интерфейс позже настраивал `systemd-networkd` с `LinkLocalAddressing=ipv6`. После добавления drop-in и реального reboot `all`, `default`, `lo`, `ens3` равны `1`; глобальных IPv6-адресов нет. `systemd-analyze cat-config` подтверждает, что исходный `/run/systemd/network/10-netplan-ens3.network` дополнен проектным drop-in. Повторное применение после reboot прошло и сохранило IPv4 SSH и HTTPS.

После reboot проверены: ожидаемый публичный IPv4-адрес, DNS A без AAAA, `bbr` и `fq`, SSH, WARP SOCKS5 только на `127.0.0.1:40000` с `warp=on`, Xray `Configuration OK`, активные x-ui/nginx/warp-svc, nginx `-t`, действующий сертификат Certbot и HTTPS 200. Внешний macOS Xray с **существующим** Vision-клиентом установил реальное REALITY-соединение и загрузил `https://example.com`; клиент не изменялся. Read-only `ipv6.verify()` прошёл после reboot.

Проверка проводилась на уже установленной одноразовой VPS по согласованию с пользователем. Fresh-install с этой новой реализацией не выполнялся. Полный `acceptance --e2e` не запускался: на VPS есть один пользовательский клиент, а этот сценарий требует ноль клиентов и временно меняет панель. Предыдущий smoke E2E относится к commit `1ecae2001fd101499996cf0bc931c25f5b4f85f6` до изменения IPv6.

## Официальный VPS-Server-Menu в текущем PR #9

Официальные PR #6/#7 объединены. Закреплён commit `3ed5166bbc5b4fb4cc3bb26616bc4db3bbe2734c`; архив `https://codeload.github.com/Diman6267/VPS-Server-Menu/tar.gz/3ed5166bbc5b4fb4cc3bb26616bc4db3bbe2734c` дал SHA256 `9d7a2aced39fe206a9cb4cd46481ee6876471458a63988b9fca152238fa7ec29`. Независимый Git fetch этого commit и сравнение SHA256 всех 25 файлов подтвердили соответствие архива дереву checkout. На закреплённом коде проверены флаги `--non-interactive --no-autostart --source-dir --pinned-commit`, а также `server-menu warp install --port 40000 --json`, `health --port 40000 --json` и `xray-outbound`.

Bob проверяет pin, digest, origin, HEAD, чистоту checkout, отсутствие посторонних symlink и конфликтующих команд до state/lock/APT. Новый checkout создаётся в staging, сверяется с архивом и переносится целиком с `.git`. Неизвестный checkout или fork требует ручной миграции. Fresh install вызывает официальный install, затем отдельный health и независимый SOCKS5/`warp=on` acceptance; adopt вызывает только health и независимый acceptance, не меняя WARP. При resume после WARP/Certbot health проверяется снова. Install требует `operation.success=true`, `operation.exitCode=0`, HEALTHY/proxy/40000 и согласованный exit 0. Коды 1/2/3/64, неполный JSON, публичный listener и непрошедший trace останавливают установку. Upstream здоровый повторный install сохраняет регистрацию и соединение.

| Проверка | Результат |
| --- | --- |
| SHA256 архива и сравнение 25 файлов с отдельным Git checkout | PASS |
| Bob unit/mock regressions, включая installer UX и resume | PASS: 107/107 на локальном Python 3.15 |
| Официальные offline shell tests install/endpoints/cron | PASS |
| ShellCheck, Bash syntax, compileall, diff check | PASS |
| Две одинаковые release-сборки и SHA256SUMS | PASS |
| Python 3.10/3.12 CI интеграционного commit | PASS: [GitHub Actions 40167709206](https://github.com/DaMistic727/Bob-auto-xray/actions/runs/40167709206), оба matrix jobs, включая tests, syntax, ShellCheck и release build |
| Smoke E2E #1: новая установка WARP, Certbot, REALITY Vision, 27/27 on-host | **PASS** на commit `1ecae200`, до добавления IPv6 |
| Независимый внешний E2E и reboot сразу после чистой установки финального IPv6-кандидата | **NOT TESTED** |

Предыдущие VPS E2E adopt/skip ниже относятся к более раннему коду. Они не подтверждают новую установку WARP в текущем release-кандидате. Smoke E2E #1 подтверждает официальный install до IPv6-изменения. Текущее ограничение Preview — отсутствие чистой установки с IPv6-этапом и независимого внешнего E2E полного финального кандидата.

## v0.3.4 · чистая Ubuntu 26.04.1 с закреплённым Xray 26.10.21

Новая одноразовая amd64 VPS была пустой: Bob, 3x-ui, nginx и WARP отсутствовали. Новый SSH fingerprint был подтверждён пользователем через доверенный канал. Домен имел единственную A-запись на эту VPS. Переданный архив кандидата имел одинаковый SHA256 на локальной машине и VPS: `6da324ff067267574d62e12712f803044db76e645a2156f6a37ef33939b23490`. После обнаруженной ошибки Certbot resume на VPS был отдельно заменён только `provision.py` с совпавшим SHA256 `f836026bd1506ac2cf34b8768d161f7a4cb603b7cc860bdcd3bd765014a798df`; финальный архив будет собран из исправленного дерева. Все инъекции выполнялись через временные `PATH` shims только для запуска установщика и были удалены до настоящего Certbot.

| Проверка | Результат | Фактическое доказательство |
| --- | --- | --- |
| Preflight и установка `--no-warp` с нуля | **PASSED** | Read-only preflight exit 0. После двух контролируемых отказов и продолжения installer exit 0, state `HEALTHY_LOCAL/skip`, `resume_count=3`, 3x-ui `v3.10.2`, Xray `26.10.21` commit `1b1647c`. Путь установки с намеренными сбоями проверен; отдельный непрерывный первый запуск без инъекций не выполнялся. |
| Resume после APT | **PASSED** | Временный `apt-get` shim трижды вернул код 100 и текст `Temporary failure resolving`; installer завершился `FAILED/APT_UPDATE`, `last_completed_stage=PREFLIGHT`, exit 1. После удаления shim настоящий APT дошёл до Certbot. [Обезличенный журнал переходов](e2e-v034-no-warp-resume.json). |
| Resume после Certbot | **PASSED после исправления** | Временный `certbot` shim вернул ошибку DNS; state `FAILED/CERTIFICATE`, `last_completed_stage=WARP`, exit 1. Первая штатная попытка resume выявила неиспользуемый повторный `mkdir` внутри state и снова завершилась exit 1. После удаления этой строки и без правки state настоящий Certbot завершил выдачу сертификата. SHA256 кортежа installation ID и реквизитов оставался `0c410550a41eaf4f3f16003998055aabb2510308ae1e667048c44694afa7d567` до/после resume и reboot. Реальный отказ ACME/DNS не симулировался как успешный тест. |
| Xray config, on-host и внешний клиент | **PASSED** | Фактический `/usr/local/x-ui/bin/config.json`: `xray run -test` exit 0, установленный binary SHA256 `a27e3f95ab6ce270956d0cecd32eda4686a811afc71c64a6a734a3dede14883e`. On-host 26/26 и временный E2E до/после reboot; [после reboot](e2e-v034-no-warp-onhost-after.json). Независимый macOS Xray 26.10.21: [6/6 до](e2e-v034-no-warp-external-before.json) и [6/6 после](e2e-v034-no-warp-external-after.json) reboot, временные клиенты удалены. |
| Native GeoData rollback | **PASSED после исправления теста** | Источник Xray v26.10.21 [меняет файлы транзакционно и откатывает их при ошибке reload](https://github.com/XTLS/Xray-core/blob/v26.10.21/app/geodata/geodata.go); [DomainRegistry.Reload](https://github.com/XTLS/Xray-core/blob/v26.10.21/common/geodata/domain_registry.go) перечитывает только активные matchers. Режим skip не использует `geosite.dat` в runtime, поэтому прежняя инъекция не проверяла нужную ветку; округление времени `journalctl --since` могло захватить старое событие. Новый тест портит используемый `geosite_RU.dat` и ждёт лог строго после journal cursor. Успешная загрузка, HTTP 404, невалидный HTTP 200, сравнение digest/mtime и восстановление исходных файлов/расписания прошли; [обезличенный отчёт](e2e-v034-no-warp-geodata-before.json). Первый прогон исправленного rollback выявил гонку ожидания панели в cleanup; после добавления ожидания итоговый exit 0. |
| Reboot и отсутствие WARP | **PASSED** | Boot ID изменился с `4586cac8-54e2-4621-b4d0-dfbfe17234d8` на `a50998e8-ece2-4fb1-a859-bf5de6157bb4`. После reboot x-ui/nginx/Fail2ban active, Certbot timer enabled, TCP/443 слушает Xray, on-host 26/26, внешний клиент 6/6, `xray run -test` exit 0. WARP package/APT source/systemd dependency/runtime outbound отсутствуют; outbounds только `direct`, `blocked`. Повторный installer отказал exit 1 без смены `HEALTHY_LOCAL` или `resume_count`. |
| `--adopt-warp` на новой VPS с существующим WARP | **PASSED** | На новом чистом образе до Bob установлен официальный `cloudflare-warp 2026.8.2115.0`: `Connected`, proxy `127.0.0.1:40000`, SOCKS trace `warp=on`. Preflight и installer exit 0, `HEALTHY_LOCAL/adopt`; 3x-ui `3.10.2`, Xray `26.10.21`, фактический config `run -test` exit 0. Регистрация, настройки, конфигурация, версия пакета, PID, время запуска и счётчик рестартов `warp-svc` не изменились при установке. On-host [27/27 до](e2e-v034-adopt-onhost-before.json) и [27/27 после](e2e-v034-adopt-onhost-after.json) reboot; независимый клиент [7/7 до](e2e-v034-adopt-external-before.json) и [7/7 после](e2e-v034-adopt-external-after.json). После reboot регистрация и настройки прежние, `warp=on`; внутренний `conf.json` клиента изменился при загрузке. Повторный installer отказал exit 1, не меняя `HEALTHY_LOCAL`, `resume_count` или регистрацию/настройки. [Сводка доказательств](e2e-v034-adopt-warp.json). |
| Первое испытание adopt с ранее использованным доменом | **FAILED из-за внешнего лимита ACME** | Bob прошёл WARP без изменения регистрации, настроек, PID или рестартов, затем Certbot получил лимит повторного сертификата до 24.10.2026 05:21:32 МСК и сохранил `FAILED/CERTIFICATE`, `last_completed_stage=WARP`. Защита state не позволяла сменить домен при resume; для успешного полного E2E использован новый домен на повторно сброшенной VPS. [Обезличенное доказательство](e2e-v034-adopt-warp-attempt.json). |
| Настоящий сетевой сбой APT, DNS authorization failure, resume после реального ACME rate limit, Linux arm64 runtime | **NOT TESTED** | Контролируемые command shims проверили state machine и resume, но не имитируют фактический внешний отказ инфраструктуры. Реальный лимит повторного сертификата был обнаружен в первой попытке adopt; его истечение и resume на том же домене не проверялись. |

## Обновление закреплённого Xray-core до v26.10.21

Официальный XTLS/Xray-core [отозвал v26.10.10 и v26.10.17 из-за проблемы безопасности certificate roots и выпустил v26.10.21](https://github.com/XTLS/Xray-core/releases/tag/v26.10.21). 3x-ui остаётся v3.10.2; его официальный архив содержит старый Xray, который установщик заменяет отдельно. В `versions.lock.json` закреплены точные URL и SHA256 официальных Linux ZIP и извлечённых `xray` для amd64/arm64. Оба ZIP загружены из официального релиза, их SHA256 совпали с GitHub asset digest, бинарные SHA256 совпали с lock. Runtime arm64 на Linux не проверялся.

| Проверка нового pin | Результат | Доказательство |
| --- | --- | --- |
| Локальные регрессии и статические проверки | **PASSED** | 92/92 unittest; ShellCheck, `bash -n`, `compileall`, JSON и `git diff --check` прошли. Отдельные тесты проверяют официальный URL, сохранение 3x-ui v3.10.2, порядок stop/replace, архивный и бинарный digest, отказ при подмене binary/fork. Два запуска `tools/package.py` дали одинаковый SHA256. |
| Установленный Xray на одноразовой Ubuntu 26.04.1 amd64 | **PASSED** | Официальный бинарный SHA256 `a27e3f95ab6ce270956d0cecd32eda4686a811afc71c64a6a734a3dede14883e`; `Xray 26.10.21`, commit `1b1647c`, Go 1.27.3. Панель осталась `v3.10.2`. |
| Конфигурация, созданная 3x-ui, и on-host acceptance | **PASSED** | Фактический `/usr/local/x-ui/bin/config.json`: `xray run -test` exit 0, on-host 26/26 и временный клиент E2E; [обезличенный отчёт](e2e-xray-261021-onhost.json). Запуск отдельного бинарного файла без `XRAY_LOCATION_ASSET` сначала обнаружил отсутствие GeoData рядом с ним; с каталожными assets панели тот же тест прошёл. |
| Внешний независимый REALITY/Vision-клиент | **PASSED** | 6/6: HTTPS-подписки, реальное подключение к TCP/443, DIRECT/IP-check, OpenAI HTTP и RU block; [обезличенный отчёт](e2e-xray-261021-external.json). Временный клиент удалён. |
| Чистая установка с новым pin и reboot | **PASSED** | Выполнены после этого изменения; доказательства в разделе выше. Linux arm64 runtime **NOT TESTED**. |

## Текущий аудит `3ced196` и локальные исправления

**PASSED (локально):** рабочее дерево перед аудитом было чистым, ветка `feat/v0.3.4-installer-recovery-warp-menu` содержала локальный `3ced196`. Проверены ветви `skip` в preflight, bundle lock, установке, resume, Xray template, acceptance и внешнем сценарии; тесты подтверждают отсутствие обращения к upstream WARP API, TUN, WARP-пакету и зависимости `warp-svc` в этих ветвях. Мастер теперь спрашивает WARP сразу после домена, по умолчанию выбирает установку, а adopt предлагает только при обнаруженных `warp-cli` и активном `warp-svc`. Для adopt пропущен общий `apt-get upgrade`, способный косвенно обновить или перезапустить существующий WARP. `apt-get update` и установка необходимых пакетов остаются. Локальный прогон: **89/89 unittest**, `compileall`, `bash -n`, ShellCheck, `git diff --check` — успешно.

Первое SSH-подключение было остановлено изменившимся host key. Пользователь подтвердил новый ED25519 fingerprint через доверенный канал и разрешил полный E2E на одноразовой VPS; полученный ключ совпал. Домен имел единственный DNS A, указывающий на VPS. Архив Bob передан с совпавшим локальным и серверным SHA256 `25f503bdb17f5001b2cc2c9ccfa7dbb6a1015f56451bf552df2f40ce65f99c68`.

| Проверка на Ubuntu 26.04.1 amd64 | Результат | Доказательство |
| --- | --- | --- |
| `--no-warp --preflight-only`, чистая установка | **PASSED** | Preflight exit 0 без изменения системы; installer exit 0, `HEALTHY_LOCAL/skip`, 3x-ui `v3.10.2`, Xray `26.10.10`. |
| On-host acceptance и временный REALITY-клиент | **PASSED** | 25/25 до и после reboot; post-reboot обезличенный [JSON](e2e-no-warp-onhost-after.json), клиент удалён. |
| Фактический `xray run -test`, nginx, TCP/443, DNS, HTTPS, DIRECT | **PASSED** | Xray и nginx exit 0; Xray слушал публичный TCP/443; DNS A совпал с IPv4 сервера. Независимый macOS Xray `26.10.21` прошёл шесть [проверок до](e2e-no-warp-external-before.json) и [после](e2e-no-warp-external-after.json) reboot: REALITY/Vision, HTTPS-подписки, DIRECT, IP-check DIRECT, OpenAI HTTP, RU block. ZIP Xray сверяли с официальным SHA256 `926cc55fda2a8757dabe4f22dc98772f218ace025f101bd0b68aee232e59d5dc`. |
| Native GeoData, BBR/FQ, UFW, Fail2ban, Certbot | **PASSED** для штатной конфигурации | Встроенные проверки 25/25; BBR=`bbr`, qdisc=`fq`, UFW active, jails `3x-ipl` и `sshd`, Certbot timer enabled, nginx/Xray active. Certbot production certificate и renewal dry-run завершились в установщике. |
| Отсутствие WARP-зависимостей | **PASSED** | Пакет `cloudflare-warp` отсутствует, `warp-svc` inactive, `systemctl cat x-ui` не содержит `warp-svc`, runtime config не содержит WARP outbound/rules. |
| Reboot и повторная установка | **PASSED** | Boot ID изменился с `f39bf7d3-7a2c-4551-b825-dde50ccc50cf` на `ca4a5a95-11dc-4a76-b0b3-c3ad0987d275`; повторные on-host/external проверки прошли. Повторный installer exit 1, state остался `HEALTHY_LOCAL`, `resume_count=0`. |
| Инъекция невалидного GeoData HTTP 200 и rollback | **FAILED** | Встроенный Xray не откатил файл `geosite.dat`; строгий E2E exit 1. Исправленный тест теперь сохраняет исходные файлы и в `finally` восстанавливает их атомарно. Повторный запуск подтвердил четыре исходных SHA256 и 25/25 штатной acceptance; это не отменяет FAILED для rollback. |
| Отдельный VPS E2E `--adopt-warp`; реальные APT/DNS/Certbot/несовместимый WARP fault injection и resume | **NOT TESTED** | Нужен новый чистый снимок или вторая одноразовая VPS. Локальные regression tests есть, они не заменяют реальную проверку. |

Сценарий для оставшихся проверок: [E2E-NO-WARP.md](E2E-NO-WARP.md). **Production-ready не подтверждён:** GeoData rollback провалился, adopt и реальные failure/resume сценарии ещё не проверены.

## Базовый аудит опционального WARP до VPS E2E · 23 октября

В тогдашнем кандидате были добавлены режимы install/adopt/skip, сохранение режима в state, защита от смены при resume, маршрутизация и acceptance по режиму, а также проверки внешнего клиента без WARP. Локальный Python unittest: 85/85; `compileall`, ShellCheck и `bash -n` прошли. Двукратная локальная сборка дала одинаковый SHA256 payload; `SHA256SUMS` проверен. Режим skip не вызывает меню, не обращается к WARP, не требует `/dev/net/tun`, не включает `warp-svc` в unit x-ui и не проверяет пакет `cloudflare-warp`. Проверка bundle пропускает WARP keyring только в adopt/skip, сохраняя проверки остальных файлов. Regression подтверждает, что несовместимый upstream guard не блокирует полный mock-проход установки skip. Режим adopt выполняет только read-only проверки существующего клиента. Исторические E2E ниже относятся к более ранним кандидатам и не подтверждают эту доработку.

На момент старого коммита `3ced196` pin меню отсутствовал. Результаты последующего E2E `--no-warp` приведены выше; актуальная интеграция описана в начале документа.

## История v0.3.4: UX-исправления до официального WARP smoke-теста

Локально прошли 75/75 Python-тестов под Python 3.12, ShellCheck, `bash -n`, `compileall` и двукратная сборка с одинаковыми SHA256. [CI PR #9](https://github.com/DaMistic727/Bob-auto-xray/actions/runs/39426489924) прошёл на Python 3.10 и 3.12. Тесты охватывают отсутствие ложного APT-предупреждения при активном `unattended-upgr`, однократное сообщение при реальном lock, TTY/non-TTY экран без ссылки на подписки и отказ при несовместимом официальном `main` до системных изменений.

Эти результаты относятся к прежнему UX-кандидату PR #9 до закрепления официального меню. Текущий код использует безопасные параметры установщика и публичный non-interactive WARP API на точном commit, указанном в начале документа.

Read-only проверка существующей VPS подтвердила работающие `warp-svc`, `x-ui`, nginx и Bob `HEALTHY_LOCAL` с 26/26 on-host checks. SOCKS5 слушает только `127.0.0.1:40000`; health установленного меню вернул `HEALTHY`, proxy mode и `warp=on`, cron restart отсутствует. Источник **установленного ранее** меню — форк `DaMistic727/VPS-Server-Menu`, commit `a84dfe03191e72c8853959ad47e5f816b0118b4b`. Сервер не менялся. Эти результаты не подтверждают поведение новой интеграции с официальным `main`.

Позднее upstream предоставил безопасные параметры установщика и WARP CLI; Bob закрепил точный commit и SHA256. Итог последующего официального WARP smoke-теста приведён в начале отчёта.

## Предыдущий v0.3.4 UX release candidate · 19 октября

На предыдущем кандидате локально прошли 70 Python regression tests под Python 3.12 и системным Python 3.9, `compileall`, `bash -n` и ShellCheck для bootstrap. В число новых регрессий входят мастер с уже заданным email, понятные ошибки и отмена, TTY/NO_COLOR progress, heartbeat длительной команды и загрузки с сохранением полного вывода, Ctrl+C, отсутствие curl progress table, классификация ACME rate limit и перевод подтверждённого UTC-времени в МСК. Python 3.10 в локальной среде отсутствует; [GitHub Actions run 39293995469](https://github.com/DaMistic727/Bob-auto-xray/actions/runs/39293995469) успешно проверил Python 3.10 и 3.12, ShellCheck, compileall, bootstrap tests и воспроизводимую сборку с SHA256. Локальная двукратная сборка также дала одинаковые digest и прошла `SHA256SUMS`.

PR #8 был объединён до завершения обязательного E2E, вопреки собственному описанию PR. На тот момент v0.3.4 ещё не был готов к выпуску: требовались настоящий сертификат Let’s Encrypt, REALITY/Vision, WARP и проверка после reboot. Известный exact-set rate limit препятствовал выдаче сертификата; повторную выдачу до подтверждённого ACME времени не запускали. Более поздние результаты и оставшиеся ограничения Preview приведены в начале отчёта.

В предыдущем кандидате lock закреплял commit `a84dfe03191e72c8853959ad47e5f816b0118b4b` собственного форка и SHA256 архива `d0497cccd2ff93feb5dba18d453286de027cd09b05ca5febc57818ad27ad2aeb`. Проверка функционального `HEALTHY` на VPS относится к этому коду; после изменений UX новый полный E2E ещё нужен.

## v0.3.4 candidate: installer recovery и VPS-Server-Menu

Локально проходят 61 Python regression tests. Они проверяют APT lock timeout, сохранение уже выведенного stdout при реальном subprocess timeout, ожидание фоновых apt/unattended процессов, ограниченный network retry, отдельные dependency/dpkg/systemd/timeout причины, запрет слепого повтора частичного install, root-only redacted log, сохранение credentials, installer flock, разрешённый retry Certbot, отказ resume после других поздних стадий, корректный выход interactive wizard без traceback, TTY/non-TTY/NO_COLOR и non-interactive WARP contract.

Read-only диагностика текущей Ubuntu 26.04.1 подтвердила точное пересечение: cloud-init запустил provider `apt-get dist-upgrade` в 05:01:19 и держал dpkg-транзакцию до 05:05:51; v0.3.3 начал свой пакетный этап в 05:01:31 и завершился `apt-get exited 100` в 05:01:36. Старый установщик не сохранил stderr, поэтому конкретная строка lock отсутствует, но одновременная активная dpkg-транзакция подтверждена APT/dpkg/journal. Это делает lock contention наиболее обоснованной причиной, без заявления о прямом stderr-доказательстве.

До запуска на VPS отсутствовали nginx, Certbot, 3x-ui, VPS-Server-Menu, WARP и Fail2ban; UFW был неактивен, `dpkg --audit` чист, TCP слушали только SSH и local resolver. Legacy state содержал только сгенерированные v0.3.3 параметры, `FAILED` и progress log. После реального reboot resume кандидата успешно завершил APT, BBR/FQ, firewall и установку VPS-Server-Menu/WARP. WARP подтвердил `HEALTHY`, proxy mode, loopback-порт 40000 и Cloudflare trace `warp=on`; diagnostic log имеет режим 0600.

Дальнейшая установка остановлена внешним exact-set rate limit Let’s Encrypt с указанным CA временем повтора после `2026-10-19 21:39:10 UTC`. Кандидат сохранил `FAILED/CERTIFICATE`, credentials и завершённый этап `WARP`; для безопасного повтора добавлена проверка ownership nginx/ACME webroot и повторная функциональная проверка WARP. Из-за CA-ограничения полный clean-install, REALITY E2E и post-install reboot v0.3.4 пока не подтверждены.

VPS-Server-Menu получил отдельный upstream PR с командами `server-menu warp install|health|xray-outbound`, JSON health и exit codes 0/2/3. Его offline mocks проверяют сохранение существующей регистрации, создание отсутствующей регистрации, proxy/port до connect, отсутствие автоматического WARPSCOUT, отсутствие cron, loopback-only listener и pinned install с сохранённым `.git` без `.bashrc`.

На том этапе lock Bob временно указывал на точный commit ветки upstream PR из форка автора. Теперь этот pin удалён; предыдущие доказательства v0.3.3 не приписываются новому архиву.

## v0.3.2: TCP BBR/FQ

Выполнен полный clean-install E2E на новой Ubuntu 26.04.1 LTS amd64 в KVM. Исходной точкой был тег `v0.3.2` (`b0894a3`), однако до provisioning аудит выявил edge case для минимальных образов: без `modinfo` preflight мог не распознать существующий `tcp_bbr.ko*`. На этой VPS проблема не воспроизвелась, потому что `kmod` уже присутствовал. Кандидат исправлен до установки: read-only probe проверяет дерево модулей запущенного ядра, а provisioning устанавливает `kmod` до возможного `modprobe`. Добавлен regression без мутаций системы.

Локально прошли 37/37 Python tests, из них 15 проверяют BBR. `--preflight-only` сохранил исходные `cubic`, `fq_codel`, незагруженный `tcp_bbr` и не создал управляемых файлов. Полная установка запускалась без `--adopt-warp`, самостоятельно создала WARP-регистрацию и завершилась `HEALTHY_LOCAL` после 26/26 проверок.

BBR проверен независимо от общего acceptance. До установки были доступны `reno cubic`, runtime использовал `cubic`, а default qdisc был `fq_codel`. После установки и после реального reboot доступны `reno cubic bbr`, runtime использует `bbr`, `net.core.default_qdisc=fq`, модуль `tcp_bbr` загружен и закреплён. Новый подключённый TCP-сокет использует BBR, явный override выбирает `reno`. Управляемые файлы — `/etc/sysctl.d/99-zz-bob-auto-xray-bbr.conf` и `/etc/modules-load.d/99-bob-auto-xray-bbr.conf`; чужих конфликтов и duplicate-настроек нет. Повторное применение сохранило содержимое файлов и runtime без изменений.

Во время reboot Ubuntu перешла с kernel `7.0.0-30-generic` на `7.0.0-38-generic`; BBR/FQ и модульная конфигурация сохранились. Фактический root qdisc интерфейса `ens3` — `pfifo_fast`; это отдельно зафиксированная диагностика устройства. `tc qdisc replace` не применялся, и измерений ускорения VPN не проводилось.

| Проверка | Результат |
|---|---|
| Clean Ubuntu 26 preflight | PASS, read-only |
| Fresh WARP registration | PASS |
| Automatic BBR installation | PASS |
| TCP socket uses BBR | PASS |
| FQ default qdisc | PASS |
| REALITY Target UI | PASS, save/reopen до и после reboot |
| Firefox REALITY Vision | PASS |
| DIRECT/WARP/RU routing | PASS |
| Geodata Auto-Update | PASS, hot reload/failure/rollback |
| Certbot / nginx / PHP | PASS |
| Reboot persistence | PASS |
| External Mac E2E | PASS, 7/7 до и после reboot |

On-host E2E прошёл 26/26 до и 26/26 после reboot. Внешний официальный Xray 26.10.10 для macOS arm64 прошёл 7/7 до и после reboot. Временные клиенты удалены, постоянных клиентов осталось `0`. REALITY Target равен `/run/selfsni/nginx.sock` в API, SQLite DB, реальной веб-форме и runtime JSON; `dest` отсутствует. После штатного UI-save и повторного открытия Target сохранился. [Полное обезличенное evidence v0.3.2 →](reference-v032-e2e.json)

Опубликованный immutable tag `v0.3.2` служил базой, но полный provisioning выполнялся кандидатом с исправлением из текущего PR, как требовал найденный до установки edge case. Поэтому результаты относятся к v0.3.2-derived кандидату и не приписываются неизменённым байтам опубликованного архива.

## iOS Happ/INCY: пользовательский E2E

18 октября 2026 года пользователь проверил Happ и INCY на физическом iPhone. **iOS Happ/INCY — user-verified E2E: VPN connection, applied routing and WARP confirmed.** Подтверждены успешное VPN/VLESS REALITY подключение, применение клиентской и серверной маршрутизации, прохождение выбранного трафика через WARP и нормальная работа обоих приложений.

Это пользовательская проверка, а не CI, эмулятор или тест, выполненный Codex. Она не включает packet capture, отдельные измерения DNS leaks, UDP/QUIC или точную проверку каждой категории GeoSite. Android не проверялся.

## v0.3.1: REALITY Target UI

Patch-релиз заменяет legacy-ключ `realitySettings.dest` на единственный `realitySettings.target` при создании inbound. В 3x-ui v3.10.2 `rawInboundToFormValues()` передаёт raw `streamSettings` прямо в `methods.reset()`, а поле формы связано с `streamSettings.realitySettings.target`.

Проверены четыре независимых уровня после штатного API update, реального сохранения веб-формы, restart x-ui и reboot:

- API: `target=/run/selfsni/nginx.sock`, `dest` отсутствует;
- SQLite DB: то же значение и только `target`;
- веб-редактор: поле «Цель» визуально показывает Unix socket; после «Сохранить изменения» и повторного открытия значение сохранено;
- runtime Xray JSON: `target=/run/selfsni/nginx.sock`, `dest` отсутствует, `xray run -test` проходит.

Веб-редактор штатно нормализовал tag с `inbound-443` на `in-443-tcp`; routing rules глобальны и от inbound tag не зависят. После UI-save прошли 25/25 checks, REALITY fallback и Firefox Vision E2E. Те же 25/25, on-host и внешний E2E прошли после reboot; временные клиенты удалены. [Target evidence →](reference-target-acceptance.json)

Дополнительно после reboot подтверждены `TZ=Etc/UTC` у процесса Xray, cron `0 0 * * *`, outbound `direct` и четыре native geodata assets. Это по-прежнему соответствует 03:00 Europe/Moscow.

## v0.3.0: Ubuntu 26, чистая установка

Проверенная среда: новая Ubuntu 26.04.1 LTS amd64, kernel `7.0.0-38-generic`. До запуска отсутствовали Bob Auto Xray, 3x-ui, nginx, Certbot и регистрация Cloudflare WARP; TCP слушали только SSH и локальный DNS. Адрес и домен удалены из публикуемых материалов.

Полный запуск выполнен без `--adopt-warp`:

```sh
bash /root/selfsni/install.sh --domain vpn.example.com
```

Установщик сам подключил официальный Cloudflare repository для Ubuntu `resolute`, установил WARP `2026.8.2110.0`, создал регистрацию, включил proxy mode на `127.0.0.1:40000` и подтвердил `Connected / healthy`. В ходе первого кандидата обнаружена ошибка прав нового APT keyring при строгом `umask 077`; установщик исправлен и чистый preflight повторён. Provisioning исправленного кандидата дошёл до всех компонентов. Новая проверка планировщика сначала ожидала необязательную INFO-строку при runtime loglevel `warning`; проверка заменена фактическим E2E планировщика и повторно прошла.

Фактические версии:

| Компонент | Версия |
|---|---|
| Ubuntu | 26.04.1 LTS amd64 |
| Kernel | 7.0.0-38-generic |
| 3x-ui | 3.10.2 |
| Xray-core | 26.10.10, commit `701af60`, Go 1.27.2 |
| Cloudflare WARP | 2026.8.2110.0 |
| nginx | 1.28.3-2ubuntu1.11 |
| PHP-FPM | 8.5.4-0ubuntu1.3 |
| Certbot | 4.0.0-4 |
| Fail2ban | 1.1.0-9 |
| UFW | 0.36.2-9build1 |

## Native Geodata Auto-Update

Используется только встроенный Xray `geodata`; cron jobs и дополнительные systemd timers не создаются. Исходный код Xray 26.10.10 использует локальный timezone процесса. Drop-in `x-ui.service` задаёт `TZ=Etc/UTC`, Xray наследует эту переменную, а `geodata.cron` равен `0 0 * * *`. Это соответствует ровно 03:00 Europe/Moscow (UTC+3 без сезонного перевода) и не меняет системный timezone VPS.

Через `geodata.outbound=direct` настроены четыре стандартных источника 3x-ui:

- Loyalsoldier: `geosite.dat`, `geoip.dat`;
- runetfreedom: `geosite_RU.dat`, `geoip_RU.dat`.

Активный E2E временно переключал cron на каждую минуту. Все четыре файла скачались, их mtime изменился, категории повторно прочитались, а PID Xray остался прежним. Затем 404 оставил все digest/mtime неизменными. HTTP 200 с невалидным protobuf вызвал reload failure и атомарный rollback; digest/mtime и категории сохранились. В `finally` восстановлены production assets, `direct` и `0 0 * * *`. Настройки видны в `geodataSources` 3x-ui, проходят API save round-trip и сохранились после reboot. [Обезличенный geodata E2E →](reference-geodata-acceptance.json)

## Acceptance и реальные соединения

Локально прошли 22 unittest/bootstrap tests, включая отдельный regression для модели REALITY Target, права APT keyring, точную native geodata-конфигурацию, источники и обязательные protobuf-категории.

До и после reboot прошли 24/24 базовые on-host проверки:

- Basic UI/API save round-trip, runtime Xray и geodata;
- HTTPS-панель, login/CSRF/logout и общий сертификат трёх TLS listeners;
- REALITY fallback → PROXY v1 → Unix socket → nginx/PHP;
- WARP через loopback при системном `warp=off`;
- RU/UA/private/BitTorrent block, AI/IP-check через WARP и обычный DIRECT;
- Happ/INCY contracts, UFW, Fail2ban, Certbot timer и все systemd services.

On-host E2E создал одного временного клиента, проверил Firefox VLESS REALITY Vision, route-only sniffing, реальные подписки и маршрутизацию, затем удалил клиента. [Обезличенный on-host JSON →](reference-onhost-acceptance.json)

Внешний Mac/arm64 Xray 26.10.10 до и после reboot подключался к публичному TCP/443. Проверены REALITY Vision, DIRECT trace, отдельный WARP egress, OpenAI HTTP exchange с ростом `warp-outbound` counters, блокировка RU domain/IP/foreign-name-to-RU-IP и отсутствие публичного SOCKS5. [Обезличенный внешний JSON →](reference-external-acceptance.json)

Выполнена реальная перезагрузка: boot ID изменился; `x-ui`, nginx, WARP, Fail2ban, PHP 8.5 FPM и Certbot timer запустились автоматически. Production geodata JSON и timezone сохранились. После повторных on-host и внешних E2E постоянных клиентов осталось ноль. [Краткое reboot evidence →](reference-reboot-acceptance.json)

Полный обезличенный снимок API и runtime находится в [reference-config-redacted.json](reference-config-redacted.json).

Ранние исходные отчёты v0.1.0 на Ubuntu 24.04 с PHP 8.3 сохранены без изменений в [history/](history/README.md). Они не используются как актуальное доказательство v0.3.x.

## v0.2.0: отдельная прежняя среда

v0.2.0 проверялся на Ubuntu 24.04.5 LTS amd64 с уже существующим WARP через `--adopt-warp`. В том прогоне регистрация WARP не создавалась заново. Эти результаты не использовались как доказательство совместимости v0.3.0 с Ubuntu 26.

## Границы подтверждения

- Ubuntu 22.04 и arm64 VPS не проверялись отдельным clean install.
- iOS Happ/INCY проверены пользователем на физическом iPhone; Android не проверялся.
- DNS leaks, отдельные UDP/QUIC-сценарии и точное соответствие каждого клиентского правила не измерялись.
- Полный прогон выполнен на кандидате от `v0.3.2` с исправлением минимального BBR preflight из текущего PR; неизменённый опубликованный архив после этого исправления отдельно не разворачивался.
- Подключение с подтверждённого российского source IP и UDP через WARP SOCKS отдельно не проверялись.
- Классификация GeoIP/GeoSite зависит от upstream; установщик и E2E проверяют digest/структуру и все используемые категории.

## Кандидат: панель через Self-SNI HTTPS/443

Новые проверки не меняют старые отчёты о других версиях. Архитектура и модель
угроз — [PANEL-HTTPS.md](PANEL-HTTPS.md), результаты текущего кандидата —
[PANEL-HTTPS-REPORT.md](PANEL-HTTPS-REPORT.md), безопасные числовые доказательства —
[panel-https-evidence.json](panel-https-evidence.json).

Локально: `PYTHONPATH=src python3 -m unittest discover -s tests -v`, ShellCheck,
Bash syntax, compileall, diff-check и два идентичных локальных release build.
Сборка локальная и не публикует release; feature-ветка уже отправлена в GitHub.
`tests/test_panel_proxy.py` покрывает URL/internal endpoint, отсутствие UFW
allow для панели, bootstrap gate и порядок TLS/loopback/проверенного ядра.
`tests/test_panel_checks.py` проверяет fail-closed probes, PWA asset и валидный
16-byte WebSocket handshake key.

На одноразовой Linux VPS с уже установленными Nginx и OpenSSL:
`PYTHONPATH=src python3 tools/test_panel_proxy.py`. Изолированный harness
создаёт временный Unix socket, loopback HTTPS upstream и тестовые сертификаты.
Он проверяет реальные Nginx URI/Host/IP headers, redirects, POST >8 KiB,
WebSocket frame, login 429 и две ошибки upstream TLS (hostname/trust).
Публичных тестовых TCP listener нет; временные процессы завершаются в finally.

После запуска/рестарта x-ui дождитесь ответа внутреннего HTTPS, затем запускайте
`PYTHONPATH=src python3 -m selfsni.acceptance`. Немедленный вызов после
`systemctl restart` может попасть в окно инициализации API: состояние active
не гарантирует готовность listener. Для `--e2e --geodata-e2e` разрешены только
одноразовые zero-client VPS. Повторите приёмку после reboot и отдельно проверьте
внешний браузер, внешний Vision и недоступность внутреннего порта. Не считайте
моки, локальный Nginx harness или on-host Vision внешним E2E.

### Code-review ревизия внешнего пробника, 29 октября 2026

Новые regression tests: `test_external_probe.py`, `test_external_acceptance.py`
и `test_panel_bootstrap.py`. Они проверяют TCP refusal/timeout, реальный
loopback TLS+SNI, untrusted/wrong-name/другой доверенный сертификат, возможный
TCP interception, INCONCLUSIVE JSON/exit 2, продолжение независимых checks,
частичный create/lost response, ownership, marker retention и process cleanup.
Для TLS используются временные сертификаты OpenSSL, не credentials VPS.
Явный TCP refusal дополнительно тестируется детерминированной инъекцией:
если реальный localhost refusal фильтруется текущей сетью, соответствующий
live-local case отмечается skipped/NOT VERIFIED, а не PASS. Это не проверка VPS.

Полная локальная команда требует разрешённых loopback bind/connect. В Codex
sandbox без сети используйте штатное разрешение на запуск тестов; не заменяйте
реальный TLS mock-результатом. macOS без Nginx: новый Nginx integration
NOT TESTED локально. CI на Ubuntu 24.04 устанавливает существующие runtime
Nginx/OpenSSL и запускает настоящий proxy harness в обеих Python 3.10/3.12 jobs.
CI должен подтвердить результат фактически; наличие job ещё не означает PASS.
Статусы и exit codes нового probe описаны в [PANEL-HTTPS.md](PANEL-HTTPS.md).

Исторические 136/136, Nginx 7/7, браузер и VPS 32/32 → 31/32 после reboot
не переносятся на новые байты. Новый clean install, reboot и внешний Vision
этой ревизии не запускались. P1 IPv6 ens3 остаётся отдельным release blocker;
ipv6.py, sysctl, networkd и Netplan в этой ревизии не изменяются.

# Bob Doctor: контракт и границы

> Перенос PR #11 на main v0.3.8 (`be69945`) и исправления аудита P1–P3 проверены локально и в CI. VPS E2E перенесённого Doctor (`4428fd8`): **PASS** на нодах A/B/C/D, отчёт — [E2E-PR11-DOCTOR.md](E2E-PR11-DOCTOR.md). Прежние результаты VPS относятся только к кандидату `badbe6f` на базе v0.3.4 и сохранены в [DOCTOR-E2E.md](DOCTOR-E2E.md) как история.

Запуск от root: `bob doctor [--deep] [--json]` на новых установках или `install.sh doctor [--deep] [--json]` из проверенного архива на любой ноде. Диагностика **не меняет** state, `resume_count`, клиентов, inbound, routing, GeoData, сертификаты, службы, UFW, Fail2ban или WARP, не вызывает `acceptance.verify()` и не берёт установочный lock. Обычный режим не обращается к сети. `--deep` добавляет HTTPS GET (loopback и публичные пути через 443) и Cloudflare trace с timeout; GET может породить обычные логи и PHP-сессию. POST к порталу и API save/update отсутствуют.

Отчёт `--json` — ровно один объект: `schemaVersion: 1`, `scope`, `overallStatus`, `summary` (счётчики PASS/WARN/FAIL/SKIP/UNKNOWN), упорядоченный массив `checks` и `timestamp` UTC. Каждая проверка имеет `id`, `component`, `status`, `summary`, `details`, `suggestion`. Сообщения — фиксированные строки; stdout/stderr команд, исключения, FQDN, адреса, секретные пути, UUID и хэши в отчёт не копируются.

Статусы: `HEALTHY` / exit `0` — все выполненные проверки прошли (SKIP разрешён); `DEGRADED` / `1` — есть WARN без FAIL/UNKNOWN; `UNHEALTHY` / `2` — подтверждённый FAIL; `UNKNOWN` / `3` — важная проверка недоступна или установка не завершена. Отказ одного probe не прерывает остальные, отсутствие данных — `UNKNOWN`, никогда не `PASS`.

Проверки: state и маркеры схемы; службы x-ui/nginx/PHP/Fail2ban/certbot.timer; gate запуска x-ui (`core.panelGate`); основной REALITY inbound, Self-SNI target/xver и постоянный клиент `admin` (`core.adminClient`); TCP/443 и бинарник Xray против SHA256 установщика (`core.xrayPin`); Unix socket и маршруты nginx к панели и подпискам (`core.publicRoutes`); сертификат, его использование на трёх локальных TLS listeners и deploy hook; WARP и loopback SOCKS5; routing и outbounds; GeoData; UFW, jails, root-only права, внутренние listeners (`security.internalListeners`), UFW для внутренних портов (`security.internalFirewall`) и временные файлы state (`security.stateTemp`); BBR/FQ, IPv6 по всем адресам, SWAP и место. `--deep`: `deep.fallback`, `deep.panel`, `deep.subscription`, `deep.publicPanel`, `deep.publicSubscription`, `deep.warp`, `deep.egress`.

Старые ноды: политики, которых нода не получала (глобальная блокировка рекламы до v0.3.6, networkd drop-in v0.3.4, публичный порт панели v0.3.4), дают `WARN`; проверки схемы, которой у ноды нет, — `SKIP`; невозможные или неизвестные маркеры — `UNKNOWN`. Ноды, прошедшие resume до PR #17 без `ipv6`/`swap` в state при существующих файлах, дают `UNKNOWN` для этих проверок.

| Проверка | Результат |
|---|---|
| `test_doctor.py`: исходные 31 тест; FakeProbe моделирует установку v0.3.8 с настоящими шаблонами nginx | PASS |
| `test_doctor_migration.py` (P1): публичные маршруты, loopback и UFW, старые ноды v0.3.4/v0.3.5/v0.3.6 | RED 11/12 на `be69945` → GREEN 12/12; 14/14 мутаций убиты |
| `test_doctor_p2.py` (P2): некритичная атомарная установка CLI, `install.sh doctor`, IPv6 по всем scope, Xray pin, release notes | RED 9/11 на `9918add` → GREEN 11/11; 12/12 мутаций убиты |
| `test_doctor_p3.py` (P3): gate x-ui, клиент admin, временные файлы state; белый список read-only команд полного `--deep` прогона и запрет записи на диск | RED 5/8 (3 guard-теста) → GREEN 8/8 |
| `test_bootstrap.py`: bootstrap передаёт `doctor --json` только проверенному payload; без `SELFSNI_RELEASE_URL`/`SELFSNI_RELEASE_SHA256` отказывает до загрузки | PASS (guard) |
| Полный `unittest` | 289 OK, 1 skip |
| VPS E2E install/skip/adopt, старая нода v0.3.4 через `install.sh doctor` (архив и bootstrap), reboot | **PASS**, 34 прогона — [E2E-PR11-DOCTOR.md](E2E-PR11-DOCTOR.md); после reboot `system.ipv6 = FAIL` по оракулу (открытый блокер IPv6) |

Локальная проверка: `PYTHONPATH=src python3 -m unittest discover -s tests -v`, `shellcheck install.sh`, `bash -n install.sh`, `python3 -m compileall -q src tools tests`, затем `python3 tools/release.py --tag "v$(cat VERSION)"` дважды и сравнение `dist/SHA256SUMS`. CI запускает Python 3.10/3.12 на Ubuntu 24.04. Mock-тесты не заменяют E2E на одноразовой VPS: [DOCTOR-E2E.md](DOCTOR-E2E.md).
