import argparse
import ipaddress
import json
import os
from pathlib import Path
import platform
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from .api import PANEL_ACCESS, Panel, request, public_subscription_url
from . import bbr, ipv6, swap
from . import firewall as fwpolicy
from .clients import ensure_admin, verify_admin_runtime, verify_admin_subscriptions
from . import cli_install
from .core import (ROOT, CommandError, InstallError, configure_diagnostics, redact,
                   register_secrets, require, run, write, atomic_write, save, token, free_port,
                   fqdn, download, verify_bundle, wait_for, digest,
                   configure_activity)
from .certbot_errors import acme_step, classify_renewal, deploy_hook_result, explain as explain_certbot
from .apt import AptRunner, background_package_processes
from .menu_upstream import OFFICIAL_REPOSITORY, check_official_menu, install_menu
from . import menu_warp
from .install_state import (LATE_RESUME_STAGES, RESUMABLE_FAILURE_STAGES, SECURITY_STEPS, STAGES,
                            InstallerLock, bbr_mode, checkpoint, fail, initialize, ipv6_mode, load,
                            upgrade_legacy_apt_failure, validate_resume, warp_mode)
from .ui import InstallerUI, confirm, interactive_wizard
from .geodata import GEODATA_TIMEZONE, verify_server_geodata
from .portal import generate
from .tls_renewal import (LEGACY_HOOK_SCRIPT, RELOAD_STAMP, RENEW_HOOK, RENEW_HOOK_SCRIPT,
                          RETRY_DROPIN, retry_dropin)
from .routing import deeplink, inbound, server_template
from .xray_pin import XRAY_VERSION, install_pinned_xray, pinned_xray_spec

STATE = Path('/var/lib/selfsni')
DIAGNOSTIC_LOG = Path('/var/log/bob-auto-xray/install.log')
# Written next to the install log when a real run is refused before any state exists.
PREFLIGHT_LOG_NAME = 'preflight.log'
UFW_ROOT = Path('/etc/ufw')
JAIL_LOCAL = '/etc/fail2ban/jail.local'
IPLIMIT_FILES = tuple(f'/etc/fail2ban/{directory}/3x-ipl.conf'
                      for directory in ('jail.d', 'filter.d', 'action.d'))
PUBLIC_IPV4_SOURCES = ('https://api.ipify.org', 'https://checkip.amazonaws.com',
                       'https://ifconfig.me/ip')
# What the last preflight observed; no credentials are ever added here.
TRACE = []
INSTALL_LOCK = Path('/run/lock/bob-auto-xray-install.lock')
LOG_ENABLED = False
UI = None
# Paths read by the late-resume preflight; tests point this at a disposable tree.
SYSTEM_ROOT = Path('/')
ACME_WEBROOT = '/var/lib/selfsni-acme'
CERTBOT_LOG = Path('/var/log/letsencrypt/letsencrypt.log')
# Certbot reads defaults, hooks included, from these files.
CERTBOT_CLI_INI = ('/etc/letsencrypt/cli.ini', '/root/.config/letsencrypt/cli.ini')
ACME_DIRECTORIES = (('staging', 'https://acme-staging-v02.api.letsencrypt.org/directory'),
                    ('production', 'https://acme-v02.api.letsencrypt.org/directory'))
# Bounded retry of the renewal dry-run on transient network/ACME 5xx failures only.
RENEWAL_ATTEMPTS = 4
RENEWAL_BUDGET = 1200          # seconds for all attempts and pauses together
RENEWAL_ATTEMPT_TIMEOUT = 600  # one certbot run
RENEWAL_MIN_ATTEMPT = 120      # never start an attempt that cannot finish in time
RENEWAL_BACKOFF = 30           # 30, 60, 120 s (+0..50% jitter)


def host(path):
    return SYSTEM_ROOT / str(path).lstrip('/')

def stage(message):
    if LOG_ENABLED and STATE.exists():
        with (STATE / 'progress.log').open('a') as f:
            f.write(time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()) + ' ' + message + '\n')

def render(name, values):
    text = (ROOT / 'templates' / name).read_text()
    for k, v in values.items():
        text = text.replace('@@' + k + '@@', str(v))
    require('@@' not in text, 'Unexpanded template: ' + name)
    return text

def os_info(path='/etc/os-release'):
    values = {}
    for line in Path(path).read_text().splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            values[k] = v.strip('"')
    # 22.04 is not supported: its certbot 1.21 lacks --run-deploy-hooks.
    require(values.get('ID') == 'ubuntu' and values.get('VERSION_ID') in ('24.04', '26.04'),
            'Supported OS: Ubuntu 24.04, 26.04 LTS')
    require(platform.machine() in ('x86_64', 'aarch64'), 'Supported architectures: amd64, arm64')
    return values

CONTROLLED_PATHS = [
    '/usr/local/x-ui', '/etc/x-ui', '/root/VPS-Server-Menu', '/etc/nginx',
    '/etc/letsencrypt', '/var/www/selfsni', '/var/lib/selfsni-acme', '/run/selfsni',
    '/etc/tmpfiles.d/selfsni.conf', '/etc/systemd/system/x-ui.service.d',
    '/etc/systemd/system/nginx.service.d/selfsni.conf',
    '/etc/systemd/system/x-ui.service', '/usr/bin/x-ui', '/etc/fail2ban/jail.local',
    '/etc/fail2ban/jail.d/selfsni-ssh.local', *IPLIMIT_FILES,
    '/etc/apt/sources.list.d/cloudflare-client.list', str(bbr.SYSCTL_CONFIG),
    str(bbr.MODULE_CONFIG), str(ipv6.CONFIG),
    '/usr/local/lib/bob-auto-xray', RETRY_DROPIN,
]

DOCTOR_LIB = cli_install.LIBRARY
DOCTOR_COMMAND = cli_install.COMMAND
DOCTOR_PYTHON = cli_install.PYTHON


DOCTOR_NOTES = {
    'library-occupied': 'Каталог Doctor занят; Doctor не установлен, чужие файлы не изменены.',
    'command-name-taken': 'Имя bob занято другой программой; модуль Doctor сохранён без глобальной команды.',
    'command-failed': 'Модуль Doctor сохранён, но команду bob создать не удалось.',
    'failed': 'Bob Doctor не сохранён; запустите его из архива релиза: install.sh doctor.',
}


def install_doctor_cli():
    """Persist the packaged diagnostic CLI; a failure never fails the VPN installation.

    The library appears atomically (staged copy, then rename) and the command
    is published with link(), which never replaces an existing name.
    """
    if DOCTOR_LIB.exists() or DOCTOR_LIB.is_symlink():
        return {'status': 'library-occupied', 'command': None}
    staging = None
    try:
        staging = Path(tempfile.mkdtemp(prefix='.' + DOCTOR_LIB.name + '.', dir=DOCTOR_LIB.parent))
        # Package, VERSION and a manifest that later proves ownership to cli-upgrade.
        cli_install.stage_library(staging, ROOT / 'src/selfsni', (ROOT / 'VERSION').read_text().strip())
        os.rename(staging, DOCTOR_LIB)
        staging = None
    except Exception:
        return {'status': 'failed', 'command': None}
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
    if shutil.which('bob') is not None or DOCTOR_COMMAND.exists() or DOCTOR_COMMAND.is_symlink():
        return {'status': 'command-name-taken', 'command': None}
    script = cli_install.wrapper(DOCTOR_LIB, DOCTOR_PYTHON)
    temporary = None
    try:
        fd, temporary = tempfile.mkstemp(prefix='.' + DOCTOR_COMMAND.name + '.', dir=DOCTOR_COMMAND.parent)
        os.close(fd)
        write(temporary, script, 0o755)
        os.link(temporary, DOCTOR_COMMAND)
    except FileExistsError:
        return {'status': 'command-name-taken', 'command': None}
    except Exception:
        return {'status': 'command-failed', 'command': None}
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)
    return {'status': 'installed', 'command': str(DOCTOR_COMMAND)}


NGINX_ROOT = Path('/etc/nginx')
PROC_ROOT = Path('/proc')
NGINX_BINARY = '/usr/sbin/nginx'
NGINX_CGROUP = '/system.slice/nginx.service'
# APT_INSTALL installs nginx with its default site; certificate() swaps it for
# Bob's HTTP-01 site. Nothing else may exist before NGINX_PORTAL.
NGINX_RESUME_SITES = {'APT_INSTALL': ('default',), 'FIREWALL': ('default',), 'WARP': ('default',),
                      'CERTIFICATE': ('default', 'selfsni-http')}


def check_resume_nginx_config(stage, root=None):
    root = Path(root or NGINX_ROOT)
    enabled, conf_d = root / 'sites-enabled', root / 'conf.d'
    for entry in (enabled.iterdir() if enabled.is_dir() else ()):
        target = root / 'sites-available' / entry.name
        require(entry.name in NGINX_RESUME_SITES[stage] and entry.is_symlink() and
                target.is_file() and not target.is_symlink() and
                os.path.realpath(entry) == os.path.realpath(target),
                'Чужая nginx-конфигурация обнаружена во время resume')
    require(not (conf_d.is_dir() and any(conf_d.iterdir())),
            'Чужая nginx-конфигурация обнаружена во время resume')


def owned_nginx_http(resume_state, listeners, command=run, proc_root=None, nginx_root=None):
    """True only when every TCP/80 listener is the packaged nginx.service of this run.

    A process name or binary path alone is not ownership: a container or a
    hand-started nginx has both. The unit's MainPID must listen and every
    listening PID must live in the nginx.service cgroup.
    """
    lines = [line for line in listeners.splitlines()
             if int(line.split()[3].rsplit(':', 1)[1]) == 80]
    if not (lines and resume_state and resume_state.get('stage') in NGINX_RESUME_SITES and
            '/etc/nginx' in resume_state.get('absent_paths', ()) and
            Path(nginx_root or NGINX_ROOT).is_dir()):
        return False
    pids = set()
    for line in lines:
        users = re.findall(r'\("([^"]*)",pid=(\d+),fd=\d+\)', line)
        if line.split()[3] not in ('0.0.0.0:80', '[::]:80') or not users or \
                any(name != 'nginx' for name, _ in users):
            return False
        pids.update(pid for _, pid in users)
    main_pid = command('systemctl', 'show', 'nginx.service', '--property=MainPID', '--value').strip()
    if main_pid not in pids:
        return False
    proc_root = Path(proc_root or PROC_ROOT)
    for pid in pids:
        try:
            cgroups = [line.split(':', 2) for line in
                       (proc_root / pid / 'cgroup').read_text().splitlines()]
            executable = os.readlink(proc_root / pid / 'exe')
        except OSError:
            return False
        # cgroup v2 unified line or the v1 name=systemd hierarchy.
        units = [row[2] for row in cgroups if len(row) == 3 and row[1] in ('', 'name=systemd')]
        if executable != NGINX_BINARY or not units or any(unit != NGINX_CGROUP for unit in units):
            return False
    return True


def check_resume_letsencrypt(state):
    """/etc/letsencrypt was absent before this installation: allow only Bob's lineage.

    A failure after `certbot certonly` succeeded (certbot.timer, a timeout after
    saving, Ctrl+C) leaves exactly live/README, live/<FQDN>, archive/<FQDN> and
    renewal/<FQDN>.conf; certificate() then keeps that certificate.
    """
    le, domain = host('/etc/letsencrypt'), state['domain']
    allowed = {'live': {'README', domain}, 'archive': {domain}, 'renewal': {domain + '.conf'}}
    present = {name: {x.name for x in (le / name).glob('*')} for name in allowed} if le.exists() else {}
    require(all(names <= allowed[name] for name, names in present.items()),
            'Чужие Let’s Encrypt certificates обнаружены во время resume')
    lineage = [bool(present.get(name, set()) & {domain, domain + '.conf'}) for name in allowed]
    if any(lineage):
        require(state.get('stage') == 'CERTIFICATE' and all(lineage),
                'Неполный сертификат Let’s Encrypt обнаружен во время resume')
        check_renewal_config(domain)


def _carried(state, key, valid):
    value = state.get(key)
    try:
        ok = isinstance(value, dict) and bool(valid(value))
    except (OSError, TypeError, KeyError, ValueError):
        ok = False
    require(ok, f'Результат этапа ({key}) отсутствует или не совпадает с системой; resume запрещён')
    return value


def carried_results(state, ipv6_report):
    """Validated results of completed stages that the resumed run will not repeat.

    Live checks (bbr_preflight, ipv6_preflight, WARP health) are always
    recomputed; only durable stage outputs are carried, after re-reading the
    managed files they describe.
    """
    stage = state.get('stage')
    require(stage in RESUMABLE_FAILURE_STAGES and
            state.get('last_completed_stage') in STAGES[STAGES.index(stage) - 1:STAGES.index(stage) + 1],
            f'Этап {stage} не согласован с last_completed_stage; resume запрещён')
    if stage not in ('FIREWALL', 'WARP', 'CERTIFICATE'):
        return {}
    def ipv6_result(r):
        if ipv6_mode(r) == 'managed' and ipv6_report.get('mode', 'managed') != 'managed':
            raise InstallError('IPv6 настроен Bob, но сейчас его политику проверить и восстановить нельзя '
                               f'({ipv6_report.get("detail")}); resume запрещён')
        if ipv6_mode(r) != 'managed':
            # Bob wrote nothing; its file must still be absent. The exposure
            # gate is re-checked by main() before the remaining stages.
            return (isinstance(r['reason'], str) and
                    not ipv6.CONFIG.exists() and not ipv6.CONFIG.is_symlink())
        return (r['persistentConfig'] == str(ipv6.CONFIG) and ipv6.CONFIG.read_text() == ipv6.CONTENT and
                r['networkDropin'] == ipv6_report.get('networkDropin') and
                Path(r['networkDropin']).name == ipv6.NETWORK_DROPIN and
                Path(r['networkDropin']).read_text() == ipv6.NETWORK_CONTENT and
                isinstance(r['interfaces'], list) and all(isinstance(x, str) for x in r['interfaces']))
    results = dict(
        ipv6=_carried(state, 'ipv6', ipv6_result),
        bbr=_carried(state, 'bbr', lambda r:
            (isinstance(r['reason'], str) and not bbr.SYSCTL_CONFIG.exists() and
             not bbr.SYSCTL_CONFIG.is_symlink()) if bbr_mode(r) != 'managed' else
            r['runtime'] == bbr.DESIRED and r['persistentConfig'] == str(bbr.SYSCTL_CONFIG) and
            bbr.SYSCTL_CONFIG.read_text() == ''.join(f'{k} = {v}\n' for k, v in bbr.DESIRED.items())),
        swap=_carried(state, 'swap', lambda r:
            (r['status'] == 'created' and r['path'] == str(swap.FILE) and r['bytes'] == swap.SIZE) or
            (r['status'] in ('existing', 'external') and r['path'] == str(swap.FILE)) or
            (r['status'] == 'skipped' and isinstance(r['reason'], str))))
    swap.verify(results['swap'])
    # install re-checks health only; adopt re-resolves the menu and overwrites it.
    if stage == 'CERTIFICATE' and warp_mode(state) != 'skip':
        results['menu_revision'] = _carried(state, 'menu_revision', lambda r:
            r['origin'] == OFFICIAL_REPOSITORY and r['branch'] == 'main' and
            re.fullmatch(r'[0-9a-f]{40}', r['commit']) is not None and isinstance(r['resolved_at'], str))
    return results


EXISTING_HINTS = (
    (('/usr/local/x-ui', '/etc/x-ui', '/usr/bin/x-ui', '/etc/systemd/system/x-ui'),
     'На сервере уже есть панель 3x-ui. Bob устанавливает собственную панель и существующую не '
     'перенимает: сохраните нужные данные и удалите её (`x-ui uninstall`) либо используйте другой сервер.'),
    (('/etc/nginx',),
     'Bob управляет nginx целиком и не может отличить существующую конфигурацию от своей. Если nginx '
     'не используется, удалите его вместе с конфигурацией: `apt purge nginx nginx-common nginx-core`.'),
    (('/etc/letsencrypt',),
     'Bob ведёт собственный каталог Certbot и проверяет его hooks. Если сертификаты из /etc/letsencrypt '
     'не нужны, удалите Certbot с конфигурацией: `apt purge certbot && rm -rf /etc/letsencrypt`.'),
)
EXISTING_DEFAULT_HINT = ('Это след предыдущей установки Bob или его компонента. Повторная установка '
                         'поверх существующей не поддерживается: используйте `bob` для диагностики '
                         'установленной ноды или чистый сервер.')


def existing_path(path):
    hint = next((text for prefixes, text in EXISTING_HINTS
                 if any(path.startswith(prefix) for prefix in prefixes)), EXISTING_DEFAULT_HINT)
    return InstallError(f'Обнаружена существующая установка или конфигурация: {path}. {hint}')


def check_jail_local(notes):
    """An operator's Fail2ban configuration stays as it is; only 3x-ui leftovers are a conflict."""
    path = Path(JAIL_LOCAL)
    if not (path.exists() or path.is_symlink()):
        return
    require(path.is_file() and not path.is_symlink(),
            f'{JAIL_LOCAL} не является обычным файлом; Bob не может проверить конфигурацию Fail2ban')
    require('3x-ipl' not in path.read_text(errors='replace'),
            f'В {JAIL_LOCAL} есть настройки jail 3x-ipl от другой установки 3x-ui: штатный установщик '
            '3x-ui изменил бы этот файл. Удалите из него раздел [3x-ipl] и запустите установку снова.')
    notes.append(f'Fail2ban: существующий {JAIL_LOCAL} сохранён; Bob добавит только отдельные файлы в '
                 '/etc/fail2ban/jail.d (jail sshd и штатный 3x-ipl).')


def public_ipv4():
    """The address the Internet sees; any one of the independent services is enough."""
    for url in PUBLIC_IPV4_SOURCES:
        try:
            value = run('curl', '-4fsS', '--connect-timeout', '10', '--max-time', '20', url).strip()
            if ipaddress.ip_address(value).version == 4:
                return value
        except (CommandError, ValueError):
            continue
    raise InstallError('Не удалось определить публичный IPv4 сервера: ни один из сервисов (' +
                       ', '.join(url.split('/')[2] for url in PUBLIC_IPV4_SOURCES) +
                       ') не ответил. Проверьте исходящий HTTPS и DNS на сервере и повторите запуск.')


def survey_firewall(state, listeners=()):
    """Existing UFW rules against the ports Bob needs and keeps private. Read-only."""
    present = shutil.which('ufw') is not None or any(
        (UFW_ROOT / name).exists() for name in ('user.rules', 'user6.rules'))
    return fwpolicy.survey(state['ssh_ports'], fwpolicy.internal_ports(state),
                           fwpolicy.ssh_client(os.environ.get('SSH_CONNECTION')), listeners,
                           root=UFW_ROOT if present else None, defaults=ipv6.UFW_DEFAULTS,
                           proc=PROC_ROOT)


def host_listeners():
    text = run('ss', '-H', '-lntp')
    return text, fwpolicy.parse_listeners(text, 'tcp'), \
        fwpolicy.parse_listeners(run('ss', '-H', '-lnup'), 'udp')


def pick_port(excluded, plan):
    """A free internal port that no existing firewall rule leaves open to the public."""
    for _ in range(50):
        port = free_port(excluded)
        if not plan.exposes(port):
            return port
        excluded = excluded | {port}
    raise InstallError('Не удалось выбрать внутренний порт: существующие правила UFW открывают из '
                       'интернета весь диапазон 20000–59999. Сузьте такие правила (`ufw status numbered`).')


def preflight(args, resume_state=None):
    del TRACE[:]
    notes = []
    require(os.geteuid() == 0, 'Установщик нужно запускать от root (sudo -i), иначе он не сможет '
                               'настроить систему.')
    info = os_info()
    require(Path('/run/systemd/system').exists(), 'Нужна система с systemd: Bob управляет службами '
                                                  'через systemctl. Контейнеры без systemd не поддерживаются.')
    if args.warp_mode != 'skip':
        require(Path('/dev/net/tun').exists(),
                'Для Cloudflare WARP нужно устройство /dev/net/tun, а на этом сервере его нет '
                '(часто так в контейнерах LXC/OpenVZ). Включите TUN у хостера или запустите установку '
                'без WARP: --no-warp.')
    free = shutil.disk_usage('/').free
    require(free >= 2 * 1024**3, f'Нужно не менее 2 ГиБ свободного места на /, сейчас {free // 1024**2} МиБ.')
    for p in [str(STATE), *CONTROLLED_PATHS]:
        if resume_state and p == str(STATE):
            continue
        if p == str(STATE) and STATE.is_dir() and not STATE.is_symlink() and not any(STATE.iterdir()):
            # An empty directory holds no installation: nothing to own and nothing to lose.
            continue
        if p == JAIL_LOCAL:
            check_jail_local(notes)
            continue
        if resume_state and resume_state.get('stage') in ('APT_INSTALL', 'FIREWALL', 'WARP', 'CERTIFICATE') and \
                p in resume_state.get('absent_paths', ()):
            allowed_resume_paths = {'/etc/nginx', '/etc/letsencrypt'}
            if resume_state.get('stage') in ('FIREWALL', 'WARP', 'CERTIFICATE'):
                allowed_resume_paths.update({str(bbr.SYSCTL_CONFIG), str(bbr.MODULE_CONFIG),
                                             str(ipv6.CONFIG)})
            if resume_state.get('stage') in ('WARP', 'CERTIFICATE'):
                allowed_resume_paths.update({'/root/VPS-Server-Menu',
                    '/etc/apt/sources.list.d/cloudflare-client.list'})
            if resume_state.get('stage') == 'CERTIFICATE':
                allowed_resume_paths.add('/var/lib/selfsni-acme')
            if p in allowed_resume_paths:
                if p == '/etc/nginx':
                    check_resume_nginx_config(resume_state['stage'])
                if p == '/etc/letsencrypt':
                    check_resume_letsencrypt(resume_state)
                continue
        # Existing WARP files belong to the operator in adopt/skip mode.
        if (p == '/root/VPS-Server-Menu' and args.warp_mode != 'skip') or (
                args.warp_mode in ('adopt', 'skip') and
                (p.endswith('/cloudflare-client.list') or p == '/root/VPS-Server-Menu')):
            continue
        if Path(p).exists() or Path(p).is_symlink():
            raise existing_path(p)
    warp_present = shutil.which('warp-cli') is not None if args.warp_mode != 'skip' else False
    warp_resume = bool(args.warp_mode == 'install' and resume_state and resume_state.get('stage') in ('WARP', 'CERTIFICATE'))
    require(not warp_present or args.warp_mode in ('adopt', 'skip') or warp_resume,
            'На сервере уже установлен Cloudflare WARP (warp-cli). Bob не переустанавливает его поверх: '
            'запустите установку с --adopt-warp (использовать существующий WARP как есть) или с '
            '--no-warp (не использовать WARP).')
    require(args.warp_mode != 'adopt' or warp_present,
            '--adopt-warp требует уже установленный WARP (warp-cli не найден). Запустите установку без '
            'этого флага: Bob установит WARP сам.')
    # On a fresh VPS cloud-init may still be upgrading openssh-server: sshd -T then exits 255.
    require('cloud-init' not in background_package_processes(PROC_ROOT),
            'cloud-init ещё настраивает систему; дождитесь `cloud-init status --wait` '
            'и запустите установку снова')
    # Socket activation may expose ports absent from sshd_config; preserve both.
    ssh_ports = set()
    try:
        ssh_config = run('/usr/sbin/sshd', '-T')
    except CommandError as error:
        raise InstallError('Не удалось прочитать действующую конфигурацию SSH (`sshd -T`: '
                           f'{error}). Bob не меняет firewall, пока не знает SSH-порты. Проверьте '
                           'конфигурацию командой `sshd -t` и запустите установку снова.') from error
    for line in ssh_config.splitlines():
        if line.startswith('port '):
            ssh_ports.add(int(line.split()[1]))
    connection = os.environ.get('SSH_CONNECTION', '').split()
    if len(connection) == 4:
        ssh_ports.add(int(connection[3]))
    listeners, tcp, udp = host_listeners()
    for listener in tcp:
        if 'sshd' in listener.text:
            ssh_ports.add(listener.port)
    if args.ssh_port:
        ssh_ports.add(args.ssh_port)
    require(bool(ssh_ports) and all(1 <= x <= 65535 for x in ssh_ports),
            'Не удалось определить SSH-порт. Укажите его явно: --ssh-port <порт>.')
    TRACE.append('SSH-порты: ' + ', '.join(map(str, sorted(ssh_ports))))
    TRACE.extend('listener: ' + listener.describe() for listener in tcp + udp)
    # Only a port Bob itself binds is a conflict; any other service stays as it is.
    needed = {80: 'HTTP-01 и перенаправление на HTTPS', 443: 'VLESS REALITY',
              fwpolicy.XRAY_API: 'Xray API (127.0.0.1)', fwpolicy.XRAY_METRICS: 'метрики Xray (127.0.0.1)'}
    if args.warp_mode == 'install' and not warp_resume:
        needed[fwpolicy.WARP_SOCKS] = 'SOCKS5 WARP (127.0.0.1)'
    if resume_state:
        needed[int(resume_state['panel_port'])] = 'панель 3x-ui (127.0.0.1)'
        needed[int(resume_state['sub_port'])] = 'подписки (127.0.0.1)'
    nginx_http = owned_nginx_http(resume_state, listeners, run)
    if nginx_http:
        del needed[80]
    busy = [listener for listener in tcp if listener.port in needed]
    require(not busy, 'Порты, которые нужны Bob, уже заняты:\n' + '\n'.join(dict.fromkeys(
        f'• TCP-порт {listener.port} ({needed[listener.port]}) занят: {listener.owner} слушает '
        f'{listener.text.split()[3]}' for listener in busy)) +
        '\nОстановите эту службу или перенесите её на другой порт (`ss -lntp` покажет процесс), '
        'затем запустите установку снова. Остальные службы сервера Bob не трогает.')
    for port in [80,443,62789,11111]:
        if nginx_http and port == 80:
            continue
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(('0.0.0.0', port))
            except OSError as e:
                raise InstallError(f'TCP-порт {port} ({needed[port]}) занят: система не даёт его открыть '
                                   f'({e.strerror or e}). Найдите процесс: `ss -lntp | grep :{port}`.') from e
    bob_ports = ssh_ports | set(needed) | {80, fwpolicy.WARP_SOCKS}
    foreign = [listener for listener in tcp + udp
               if listener.proto == 'udp' or listener.port not in bob_ports]
    # Loopback sockets and the DHCP/mDNS clients UFW itself serves are not worth a line.
    outside = list(dict.fromkeys(
        listener.describe() for listener in foreign if listener.public and
        not (listener.proto == 'udp' and listener.port in fwpolicy.UFW_BUILTIN_UDP)))
    if outside:
        notes.append('Сторонние службы не затронуты: ' + '; '.join(outside[:8]) +
                     (f' и ещё {len(outside) - 8}' if len(outside) > 8 else '') + '.')
    known = dict(ssh_ports=sorted(ssh_ports), warp_mode=args.warp_mode)
    if resume_state:
        known.update(panel_port=resume_state['panel_port'], sub_port=resume_state['sub_port'])
    plan = survey_firewall(known, tcp + udp)
    TRACE.append(f'UFW: enabled={plan.enabled} incoming={plan.incoming} outgoing={plan.outgoing}')
    TRACE.extend(f'UFW rule IPv{rule.family} [{rule.action}]: {rule.line}' for rule in plan.rules)
    plan.refuse()
    domain = fqdn(args.domain)
    try:
        addresses = {x[4][0] for x in socket.getaddrinfo(domain, 80, type=socket.SOCK_STREAM)}
    except socket.gaierror as error:
        raise InstallError(f'Домен {domain} не найден в DNS ({error.strerror or error}). Создайте '
                           'A-запись с публичным IPv4 этого сервера и дождитесь её обновления.') from error
    v4 = {x for x in addresses if ipaddress.ip_address(x).version == 4}
    public = public_ipv4()
    require(ipaddress.ip_address(public).is_global and v4 == {public},
            f'DNS A-запись {domain} должна содержать только публичный IPv4 этого сервера ({public}); '
            f'сейчас в DNS: {", ".join(sorted(v4)) or "A-записи нет"}. Исправьте запись и отключите '
            'проксирование CDN (в Cloudflare — режим «DNS only»).')
    v6 = {x for x in addresses if ipaddress.ip_address(x).version == 6}
    require(not v6, f'У домена {domain} есть AAAA-запись ({", ".join(sorted(v6))}). Bob работает только '
                    'по IPv4: удалите AAAA-запись и запустите установку снова.')
    ipv6_report = ipv6.preflight(domain, ufw_defaults=ipv6.UFW_DEFAULTS)
    excluded = set(ssh_ports) | {80,443,40000,62789,11111}
    if resume_state:
        panel_port = int(resume_state['panel_port'])
        sub_port = int(resume_state['sub_port'])
        require(panel_port not in excluded and sub_port not in excluded,
                'Сохранённые порты конфликтуют с системными')
        require(1024 <= panel_port <= 65535 and 1024 <= sub_port <= 65535 and panel_port != sub_port,
                'Сохранённые порты некорректны или совпадают')
    else:
        panel_port = pick_port(excluded, plan)
        sub_port = pick_port(excluded | {panel_port}, plan)
    consent = plan.consent + plan.cutoff
    over_ipv6 = list(dict.fromkeys(
        listener.describe() for listener in foreign
        if listener.address is not None and listener.address.version == 6 and listener.public and
        not listener.address.is_unspecified))
    if over_ipv6 and ipv6_mode(ipv6_report) == 'managed':
        consent.append('Bob отключит IPv6 на сервере (режим IPv4-only). Службы, которые слушают '
                       'IPv6-адреса, станут недоступны по IPv6: ' + '; '.join(over_ipv6) + '.')
    # Keep all preflight modes read-only. kmod is installed below before
    # configure() may need modprobe on a minimal Ubuntu image.
    # Read-only decision; an unsupported or foreign BBR/FQ setup never stops the installation.
    bbr_report = bbr.decision()
    credentials = (dict(panel_path=resume_state['panel_path'], sub_path=resume_state['sub_path'],
                        username=resume_state['username'], password=resume_state['password'])
                   if resume_state else
                   dict(panel_path='/' + token() + '/', sub_path='/' + token() + '/',
                        username='u' + token(8), password=token(24)))
    fresh = dict(domain=domain, ipv4=public, ubuntu=info['VERSION_ID'], codename=info['VERSION_CODENAME'],
                arch='amd64' if platform.machine() == 'x86_64' else 'arm64',
                ssh_ports=sorted(ssh_ports), panel_port=panel_port, sub_port=sub_port,
                panel_access=PANEL_ACCESS, subscription_access=PANEL_ACCESS,
                warp_mode=args.warp_mode, adopt_warp=args.warp_mode == 'adopt',
                bbr_preflight=bbr_report, ipv6_preflight=ipv6_report, **credentials,
                foreign_tcp_ports=sorted({listener.port for listener in foreign
                                          if listener.proto == 'tcp' and listener.public}),
                firewall_preflight=plan.summary(), compatibility=notes, consent_required=consent,
                status='INSTALLING')
    if resume_state:
        preserved = ('panel_path', 'sub_path', 'username', 'password', 'panel_port', 'sub_port',
                     'installation_id', 'schema', 'absent_paths', 'resume_count', 'stage',
                     'last_completed_stage', 'legacy_resume', 'approved_changes')
        fresh.update({key: resume_state[key] for key in preserved if key in resume_state})
        fresh.update(carried_results(resume_state, ipv6_report))
    return fresh


def compatibility_notes(s):
    """What preflight found on a host that is not clean, and what Bob does about it."""
    plan = s.get('firewall_preflight') or {}
    kept = plan.get('kept', [])
    lines = ['✓ ' + note for note in s.get('compatibility', [])]
    lines += ['✓ UFW, правило сохранено: ' + note for note in kept[:10]]
    if len(kept) > 10:
        lines.append(f'✓ UFW: сохранено ещё правил: {len(kept) - 10}.')
    if kept or plan.get('enabled'):
        lines += ['• UFW: Bob ' + change + '.' for change in plan.get('changes', [])]
    return lines


def approve_changes(s, approved, interactive):
    """Changes that alter how the host works today need an explicit yes; never a default."""
    required = s.pop('consent_required', [])
    pending = [item for item in required if item not in approved]
    s['approved_changes'] = list(dict.fromkeys([*approved, *required]))
    if not pending:
        return
    text = ('Установка изменит работу уже настроенного сервера:\n' +
            '\n'.join('• ' + item for item in pending))
    refusal = ('\nБез подтверждения такие изменения не выполняются. Устраните причину (команды '
               'указаны выше) или запустите установщик в терминале без --domain и подтвердите их.')
    if not interactive:
        raise InstallError(text + refusal)
    try:
        if UI:
            UI.clear()
        agreed = confirm(text + '\n\nПродолжить установку с этими изменениями?')
    except InstallError as error:
        raise InstallError(text + refusal) from error
    require(agreed, 'Установка отменена: изменения не подтверждены. Система не изменена этим запуском.')


IPV6_REASONS = {
    'external': 'обнаружена внешняя конфигурация',
    'conflict': 'обнаружена внешняя конфигурация',
    'ssh': 'SSH-сессия не подтверждена как IPv4',
    'topology': 'сетевой интерфейс не управляется netplan/systemd-networkd',
    'snapshot': 'текущее состояние IPv6 не удалось сохранить для отката',
    'apply-failed': 'применение не удалось, изменения полностью откачены',
}


def ipv6_notes(report):
    """Installer lines for the IPv6 decision; IPv4-only is claimed only when Bob verified it."""
    mode = ipv6_mode(report)
    if mode == 'managed':
        return ['✓ IPv6: отключён и закреплён (IPv4-only).']
    lines = [f'⚠ IPv6: настройка пропущена — {IPV6_REASONS.get(report.get("reason"), "причина не определена")}.']
    if report.get('detail'):
        lines.append('  ' + redact(str(report['detail'])))
    if mode == 'external':
        lines.append('  IPv6 уже отключён другим инструментом; Bob его конфигурацию не меняет.')
    else:
        lines.append('  IPv6 не отключён Bob; конфликтующие файлы не изменены.')
    if report.get('exposure'):
        lines.append('  UFW фильтрует IPv6, внутренние службы через IPv6 недоступны.')
    return lines


BBR_REASONS = {
    'container': 'контейнер без управления sysctl ядра',
    'unsupported': 'ядро не поддерживает BBR',
    'conflict': 'внешняя конфигурация задаёт другие значения',
    'external': 'внешняя конфигурация не применена',
    'apply-failed': 'применение не удалось, изменения полностью откачены',
}


def bbr_notes(report):
    mode = bbr_mode(report)
    if mode == 'managed':
        return ['✓ TCP BBR/FQ: настроены.']
    if mode == 'external':
        return ['✓ TCP BBR/FQ: уже включены внешней конфигурацией; Bob её не менял.']
    lines = [f'⚠ TCP BBR/FQ: настройка пропущена — {BBR_REASONS.get(report.get("reason"), "причина не определена")}.']
    if report.get('detail'):
        lines.append('  ' + redact(str(report['detail'])))
    return lines


def swap_notes(report):
    status = report.get('status')
    if status == 'created':
        return ['✓ Swap 2 ГиБ: создан.']
    if status == 'existing':
        return ['✓ Swap: уже настроен.']
    if status == 'external':
        return ['✓ Swap: уже есть (/swapfile настроен не Bob), не изменён.']
    return ['⚠ Swap: пропущен — ' + redact(str(report.get('reason', 'причина не определена'))) + '.']


def report_system(s):
    """Optional host settings: what Bob did, and that the VPN installation goes on regardless."""
    lines = ipv6_notes(s['ipv6']) + bbr_notes(s['bbr']) + swap_notes(s['swap'])
    for line in lines:
        UI.note(line)
    if any(line.startswith('⚠') for line in lines):
        UI.note('✓ Установка VPN продолжается.')


def late_resume_preflight(args, state):
    """SECURITY/ACCEPTANCE resume: prove that finished stages still match the system.

    The saved state is reused as is: nothing is regenerated, reinstalled or
    reissued. Every artifact the remaining steps rely on is re-read and
    compared with what the saved state would render; any divergence refuses
    the resume. Full acceptance runs afterwards.
    """
    require(os.geteuid() == 0, 'Run as root on the test/clean VPS')
    os_info()
    require(host('/run/systemd/system').exists(), 'systemd is required')
    s = dict(state)
    domain = s['domain']

    def same(path, content, mode=None):
        target = host(path)
        try:
            ok = (not target.is_symlink() and target.is_file() and target.read_text() == content and
                  (mode is None or target.stat().st_mode & 0o777 == mode))
        except OSError:
            ok = False
        require(ok, f'{path} не совпадает с сохранённым состоянием; resume запрещён')

    require(host(STATE / 'panel-ready').is_file(), 'Маркер готовности панели отсутствует; resume запрещён')
    check_renewal_config(domain)
    fullchain = f'/etc/letsencrypt/live/{domain}/fullchain.pem'
    try:
        run('openssl', 'x509', '-checkend', '0', '-noout', '-in', host(fullchain))
        hostname = run('openssl', 'x509', '-checkhost', domain, '-noout', '-in', host(fullchain))
    except CommandError as error:
        raise InstallError('Сертификат Let’s Encrypt отсутствует или истёк; resume запрещён') from error
    require('does match certificate' in hostname and 'does NOT match' not in hostname,
            'Сертификат Let’s Encrypt не соответствует домену; resume запрещён')
    same('/etc/nginx/sites-available/selfsni-http', http_site(domain))
    enabled = host('/etc/nginx/sites-enabled/selfsni-http')
    require(enabled.is_symlink() and os.readlink(enabled) == '/etc/nginx/sites-available/selfsni-http',
            'HTTP-01 сайт nginx отключён или изменён; resume запрещён')
    for path, content in nginx_files(s).items():
        same(path, content)
    same('/etc/systemd/system/x-ui.service.d/20-selfsni.conf', xui_unit_override(s['warp_mode']), 0o644)
    require(digest(host(s['xray_bin'])) == s['xray_sha256'], 'Бинарный файл Xray изменён; resume запрещён')
    # An unfinished step may have written its file; a different file is not Bob's.
    # v0.4.2 wrote the legacy hook before its renewal dry run.
    hook = host(RENEW_HOOK)
    done = 'renewal' in s['security_steps']
    legacy = hook.is_file() and not hook.is_symlink() and hook.read_text() == LEGACY_HOOK_SCRIPT
    if (hook.exists() or hook.is_symlink() or done) and not legacy:
        same(RENEW_HOOK, RENEW_HOOK_SCRIPT, 0o700 if done else None)
    for path, content in ((RETRY_DROPIN, retry_dropin(domain)), (SSH_JAIL, ssh_jail(s))):
        if host(path).exists() or host(path).is_symlink():
            same(path, content)
    if done and not legacy:
        same(RETRY_DROPIN, retry_dropin(domain), 0o644)
    # Only a rule that blocks a published port or opens an internal one refuses the
    # resume; a missing allow rule is added by the pending firewall step.
    fwpolicy.survey(s['ssh_ports'], fwpolicy.internal_ports(s), root=host('/etc/ufw'),
                    defaults=host('/etc/default/ufw'), proc=host('/proc')).refuse()
    # BBR already proved the IPv4-only policy persistent across reboot; a late
    # resume only reads it (sysctl, networkd drop-in, runtime) and never rewrites it.
    try:
        managed = ipv6_mode(s['ipv6']) == 'managed'
    except ValueError as error:
        raise InstallError('Результат этапа IPv6 в состоянии повреждён; resume запрещён') from error
    if managed:
        try:
            report = ipv6.verify()
        except InstallError as error:
            raise InstallError(f'IPv6-политика не соответствует установке ({error}); resume запрещён') from error
        require(all(report[key] == s['ipv6'].get(key) for key in ('persistentConfig', 'networkDropin')),
                'Файлы IPv6-политики отличаются от сохранённых; resume запрещён')
    else:
        require(not host(ipv6.CONFIG).exists() and not host(ipv6.CONFIG).is_symlink(),
                'IPv6-файл Bob появился, хотя IPv6 не управлялся Bob; resume запрещён')
        try:
            ipv6.check_exposure(fwpolicy.published_ports(s))
        except InstallError as error:
            raise InstallError(f'IPv6 не исключает доступ к внутренним службам ({error}); '
                               'resume запрещён') from error
    run('nginx', '-t')
    verify_panel_bootstrap(s)
    s['status'] = 'INSTALLING'
    return s


def check_renewal_config(domain):
    """Bob's lineage renews over HTTP-01 webroot from production with no hooks of its own.

    The dry run disables directory hooks and names Bob's deploy hook, but
    certbot would still run pre/post hooks of the lineage or of cli.ini, even
    in a dry run, and a lineage renew_hook would run on a real renewal.
    """
    try:
        text = host(f'/etc/letsencrypt/renewal/{domain}.conf').read_text()
    except OSError:
        text = ''
    require(re.search(r'^authenticator = webroot$', text, re.M) and
            re.search(r'^webroot_path = ' + re.escape(ACME_WEBROOT) + r',?$', text, re.M) and
            re.search(r'^server = https://acme-v02\.api\.letsencrypt\.org/directory$', text, re.M),
            'Renewal-конфигурация сертификата не соответствует HTTP-01 webroot Bob')
    require(not re.search(r'^\s*(?:pre|post|renew)_hook\s*=', text, re.M),
            'В renewal-конфигурации сертификата Bob заданы посторонние hooks')
    for path in CERTBOT_CLI_INI:
        try:
            ini = host(path).read_text()
        except FileNotFoundError:
            continue
        except OSError as error:
            raise InstallError(f'{path} недоступен для проверки hooks Certbot') from error
        require(not re.search(r'^\s*(?:pre|post|deploy|renew)[-_]hook\s*=', ini, re.M | re.I),
                f'{path} задаёт hooks Certbot; изолированная проверка продления невозможна')


def saved_secrets(s):
    admin = s.get('admin_client') or {}
    return (s.get('api_token'), s.get('reality_private'), s.get('reality_public'),
            s.get('short_id'), admin.get('id'), admin.get('subId'))


def firewall(s, public=False):
    """Publish SSH, 80 and 443 and enable UFW; the operator's rules are never edited.

    The rules are surveyed again right before the change: a rule added since
    preflight is judged the same way. Only missing allow rules are added, so a
    repeated call changes nothing. On any failure the commands of this call
    are undone in reverse order and the stage can be resumed.
    """
    plan = survey_firewall(s)
    plan.refuse()
    unapproved = [item for item in plan.consent if item not in s.get('approved_changes', ())]
    require(not unapproved, 'Сетевая конфигурация сервера изменилась после проверки системы:\n' +
            '\n'.join('• ' + item for item in unapproved) +
            '\nUFW не изменён. Запустите установщик снова: он покажет эти изменения и запросит '
            'подтверждение.')
    undo = []
    try:
        for port in plan.allow:
            run('ufw', 'allow', f'{port}/tcp',
                *(('comment', 'Self-SNI SSH') if port in s['ssh_ports'] else ()))
            if port in plan.removable:  # no existing rule names the port: the new one is Bob's alone
                undo.append(('ufw', 'delete', 'allow', f'{port}/tcp'))
        if plan.incoming != 'REJECT':  # an operator's reject is already a deny
            if plan.incoming == 'ACCEPT':
                undo.append(('ufw', 'default', 'allow', 'incoming'))
            run('ufw', 'default', 'deny', 'incoming')
        if plan.outgoing != 'ACCEPT':
            undo.append(('ufw', 'default', 'reject' if plan.outgoing == 'REJECT' else 'deny', 'outgoing'))
        run('ufw', 'default', 'allow', 'outgoing')
        if not plan.enabled:
            undo.append(('ufw', 'disable'))
        run('ufw', '--force', 'enable')
        after = survey_firewall(s)
        after.refuse()
        require(after.enabled and not after.allow,
                'UFW не подтвердил новую конфигурацию: ' +
                ('UFW не включён' if not after.enabled else
                 'нет разрешающего правила для TCP ' + ', '.join(map(str, after.allow))))
    except BaseException as error:
        # Also on Ctrl+C: the host keeps the firewall it had before this call.
        failed = []
        for command in reversed(undo):
            try:
                run(*command)
            except CommandError as problem:
                failed.append(' '.join(command) + f' ({problem})')
        if failed:
            raise InstallError('Настройка UFW не удалась, и откат выполнен не полностью: ' +
                               '; '.join(failed) + '. Проверьте `ufw status verbose` и доступ по SSH '
                               'до закрытия текущей сессии.') from error
        if isinstance(error, InstallError):
            raise InstallError(f'{error}\nИзменения UFW, сделанные этим запуском, отменены; этап можно '
                               'повторить, запустив установщик снова.') from error
        raise

def install_apt_key(source, target):
    run('gpg', '--batch', '--yes', '--dearmor', '--output', target, source)
    # The installer runs under umask 077, while APT verifies repositories as
    # the unprivileged _apt user. Signing keys are public and must be readable.
    Path(target).chmod(0o644)


def install_warp(s, lock, work):
    stage('WARP: официальный VPS-Server-Menu')
    s['menu_revision'] = install_menu(lock, work)
    s['warp_health'] = menu_warp.install()


def adopt_warp(s, lock, work):
    """Install/check the menu, then use its read-only health command."""
    s['menu_revision'] = install_menu(lock, work)
    s['warp_health'] = menu_warp.health()

def http_site(domain):
    # Keep private installer state 0700; use the public webroot in rendered config.
    return render('nginx-http.conf', {'DOMAIN': domain}).replace('/var/lib/selfsni/acme', ACME_WEBROOT)


def certificate(s, email):
    stage('nginx + Certbot HTTP-01 webroot')
    # STATE contains no traversable secrets; give nginx access only via a dedicated webroot.
    run('install', '-d', '-m', '755', ACME_WEBROOT)
    write('/etc/nginx/sites-available/selfsni-http', http_site(s['domain']), 0o644)
    default = Path('/etc/nginx/sites-enabled/default')
    enabled = Path('/etc/nginx/sites-enabled/selfsni-http')
    if default.exists() or default.is_symlink():
        # This symlink was installed by apt in this run, not an existing configuration.
        require(default.is_symlink(), 'Unexpected nginx default site')
        default.unlink()
    if enabled.exists() or enabled.is_symlink():
        require(enabled.is_symlink() and enabled.resolve() == Path('/etc/nginx/sites-available/selfsni-http'),
                'Unexpected Self-SNI HTTP site')
    else:
        enabled.symlink_to('/etc/nginx/sites-available/selfsni-http')
    run('nginx', '-t')
    run('systemctl', 'enable', '--now', 'nginx')
    run('systemctl', 'reload', 'nginx')
    # --keep-until-expiring: a resumed run never reissues a valid certificate
    # (Let's Encrypt allows 5 identical certificates per week).
    cmd = ['certbot','certonly','--non-interactive','--agree-tos','--keep-until-expiring','--webroot','-w',
           '/var/lib/selfsni-acme','-d',s['domain'],'--key-type','ecdsa']
    if email:
        cmd += ['--email', email]
    else:
        cmd += ['--register-unsafely-without-email']
    try:
        run(*cmd, timeout=300)
    except CommandError as error:
        raise InstallError('Не удалось получить SSL-сертификат.\n' + explain_certbot(error.output) +
                           '\nНастройки предыдущих этапов сохранены. После устранения причины '
                           'запустите установщик повторно для продолжения.') from error
    run('systemctl', 'enable', '--now', 'certbot.timer')

def nginx_files(s):
    """Every nginx/systemd file NGINX_PORTAL renders, as a function of the saved state."""
    panel_values = dict(SUB_PATH=s['sub_path'], SUB_PORT=s['sub_port'], DOMAIN=s['domain'], PANEL_PORT=s['panel_port'],
                        PANEL_PATH=s['panel_path'], PANEL_NO_SLASH=s['panel_path'][:-1])
    return {
        '/etc/nginx/snippets/selfsni-fastcgi.conf':
            f'include fastcgi_params;\nfastcgi_param SCRIPT_FILENAME /var/www/selfsni/index.php;\n'
            f'fastcgi_param HTTPS on;\nfastcgi_pass unix:/run/php/{s["php_service"]}.sock;\n',
        '/etc/nginx/snippets/selfsni-subscription.conf': render('nginx-subscription.conf', panel_values),
        '/etc/nginx/snippets/selfsni-panel.conf': render('nginx-panel.conf', panel_values),
        '/etc/nginx/conf.d/selfsni-tls.conf': render('nginx-tls.conf', dict(s['portal'], **panel_values)),
        '/etc/systemd/system/nginx.service.d/selfsni.conf':
            '[Service]\nUMask=0007\nExecStartPre=/usr/bin/install -d -m 0750 -o root -g root /run/selfsni\n',
    }


def php_service(sockets):
    """PHP-FPM service of the portal; another PHP version on the host stays untouched."""
    names = sorted(path.name.replace('.sock', '') for path in sockets)
    if len(names) > 1:
        # The php-fpm metapackage installed by Bob names the distribution's version.
        depends = run('dpkg-query', '-W', '-f', '${Depends}', 'php-fpm')
        names = [name for name in names
                 if re.search(r'(^|[\s,|])' + re.escape(name) + r'($|[\s,(|])', depends)]
    require(len(names) == 1, 'Не удалось определить службу PHP-FPM для страницы входа: ожидался один '
                             'сокет /run/php/php*-fpm.sock версии из пакета php-fpm. Проверьте '
                             '`systemctl status "php*-fpm"`.')
    return names[0]


def decoy(s):
    stage('Unique cloud portal + PHP-FPM + REALITY TLS socket')
    values = generate('/var/www/selfsni')
    s['php_service'] = php_service(list(Path('/run/php').glob('php[0-9]*-fpm.sock')))
    s['portal'] = values
    files = nginx_files(s)
    write('/etc/nginx/snippets/selfsni-fastcgi.conf', files['/etc/nginx/snippets/selfsni-fastcgi.conf'], 0o644)
    write('/etc/tmpfiles.d/selfsni.conf', 'd /run/selfsni 0750 root root -\n', 0o644)
    run('systemd-tmpfiles', '--create', '/etc/tmpfiles.d/selfsni.conf')
    require(re.fullmatch(r'/[0-9a-f]{48}/', s['panel_path']) is not None,
            'Panel path must contain exactly 48 lowercase hex characters')
    require(isinstance(s['panel_port'], int) and 1024 <= s['panel_port'] <= 65535,
            'Invalid internal panel port')
    from .subscriptions import validate_paths
    validate_paths(s)
    for path in ('/etc/nginx/snippets/selfsni-subscription.conf', '/etc/nginx/snippets/selfsni-panel.conf',
                 '/etc/nginx/conf.d/selfsni-tls.conf'):
        write(path, files[path])
    write('/etc/systemd/system/nginx.service.d/selfsni.conf',
          files['/etc/systemd/system/nginx.service.d/selfsni.conf'], 0o644)
    run('systemctl','daemon-reload')
    run('nginx','-t')
    run('systemctl','restart','nginx')
    run('systemctl','enable', s['php_service'])

def panel(s, lock, work):
    stage('Official non-interactive 3x-ui installer with verified offline downloads')
    cache = {}
    name = f'x-ui-linux-{s["arch"]}.tar.gz'
    spec = lock['downloads'][name]
    archive = download(spec['url'], work / name, spec['sha256'])
    cache[spec['url']] = str(archive)
    checksum = work / (name + '.sha256')
    write(checksum, spec['sha256'] + '  ' + name + '\n')
    cache[spec['url'] + '.sha256'] = str(checksum)
    for n in ['x-ui.sh','x-ui.service.debian']:
        cache[f'https://raw.githubusercontent.com/MHSanaei/3x-ui/{lock["xui_version"]}/{n}'] = str(ROOT / 'vendor/3x-ui' / n)
    mapping = work / 'curl-map.json'
    save(mapping, cache)
    shim = work / 'bin'
    shim.mkdir()
    shutil.copyfile(ROOT / 'tools/offline-curl.py', shim / 'curl')
    (shim / 'curl').chmod(0o755)
    env = dict(os.environ, PATH=str(shim) + ':' + os.environ['PATH'], SELFSNI_CURL_MAP=str(mapping),
               DEBIAN_FRONTEND='noninteractive', XUI_NONINTERACTIVE='1', XUI_SSL_MODE='none',
               SELFSNI_DEFER_FAIL2BAN='1', XUI_DB_TYPE='sqlite', XUI_SERVER_IP=s['ipv4'],
               XUI_USERNAME=s['username'], XUI_PASSWORD=s['password'],
               XUI_PANEL_PORT=str(s['panel_port']), XUI_WEB_BASE_PATH=s['panel_path'].strip('/'))
    env.pop('XUI_ENABLE_FAIL2BAN', None)
    # The stock installer starts x-ui before Bob can bind it or enable TLS.
    # An absent root-only marker blocks EVERY service start throughout bootstrap.
    require(not (STATE/'panel-ready').exists(), 'Unexpected panel bootstrap marker')
    write('/etc/systemd/system/x-ui.service.d/20-selfsni.conf',
          xui_unit_override(s.get('warp_mode', 'install')), 0o644)
    run('systemctl', 'daemon-reload')
    run('bash', ROOT / 'vendor/3x-ui/install.sh', lock['xui_version'], env=env, timeout=900)
    s['xray_sha256'] = install_pinned_xray(lock, s['arch'], work)
    cert = f'/etc/letsencrypt/live/{s["domain"]}/'
    run('/usr/local/x-ui/x-ui','setting','-webCert',cert+'fullchain.pem','-webCertKey',cert+'privkey.pem',
        '-listenIP','127.0.0.1')
    verify_panel_bootstrap(s)
    write(STATE/'panel-ready', 'loopback TLS configured\n')
    run('systemctl','daemon-reload')
    run('systemctl','restart','x-ui')
    wait_for(lambda: request(s['domain'], s['panel_port'], s['panel_path'])[0] == 200, 'HTTPS panel')
    output = run('/usr/local/x-ui/x-ui','setting','-getApiToken')
    match = re.search(r'^apiToken:\s*(\S+)', output, re.M)
    require(match is not None, 'Official CLI API-token response changed')
    s['api_token'] = match.group(1)
    register_secrets(s['api_token'])
    save(STATE/'state.json',s)
    configure_panel(s, lock)


def check_panel_settings(output, cert, key, port, path):
    """`x-ui setting -getListen -getCert -show`; tools/test_client_api.py checks the
    contract with the pinned binary after a full setting/update, as on a late resume."""
    for name, value in (('listenIP', '127.0.0.1'), ('cert', cert), ('key', key), ('port', str(port)),
                        ('webBasePath', path), ('hasDefaultCredential', 'false')):
        require(re.findall(r'^' + name + r':[ \t]*([^\r\n]*)$', output, re.M) == [value],
                'Panel bootstrap settings verification failed')


def verify_panel_bootstrap(s):
    # The pinned CLI can exit 0 after failed settings writes. Read them back
    # while the service is still gated, and validate the actual certificate/key.
    cert = f'/etc/letsencrypt/live/{s["domain"]}/'
    check_panel_settings(run('/usr/local/x-ui/x-ui', 'setting', '-getListen', '-getCert', '-show'),
                         cert + 'fullchain.pem', cert + 'privkey.pem', s['panel_port'], s['panel_path'])
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert+'fullchain.pem', cert+'privkey.pem')
    except (OSError, ssl.SSLError) as error:
        raise InstallError('Panel bootstrap TLS certificate/key validation failed') from error


def xui_unit_override(mode):
    require(mode in ('install', 'adopt', 'skip'), 'Unknown WARP mode')
    warp_unit = ' warp-svc.service' if mode != 'skip' else ''
    return (f'[Unit]\nAfter=nginx.service{warp_unit} network-online.target\n'
            f'Wants=nginx.service{warp_unit} network-online.target\n'
            'ConditionPathExists=/var/lib/selfsni/panel-ready\n'
            '[Service]\nEnvironment=TZ=' + GEODATA_TIMEZONE + '\n'
            'ExecStartPre=/usr/bin/test -S /run/selfsni/nginx.sock\n'
            'ExecStartPre=/usr/local/x-ui/x-ui setting -listenIP 127.0.0.1\n'
            'ExecStartPre=/bin/sh -ec \'/usr/local/x-ui/x-ui setting -getListen | '
            '/usr/bin/grep -Fx "listenIP: 127.0.0.1"\'\n')


def version_packages(mode):
    require(mode in ('install', 'adopt', 'skip'), 'Unknown WARP mode')
    packages = ['nginx', 'php-fpm', 'certbot', 'fail2ban', 'ufw']
    if mode != 'skip':
        packages.append('cloudflare-warp')
    return packages

def configure_panel(s, lock):
    cert = f'/etc/letsencrypt/live/{s["domain"]}/'
    api = Panel(s)
    settings = api.call('setting/all', {}, method='POST')
    settings.update(subEnable=True, subListen='127.0.0.1', subPort=s['sub_port'],
        subDomain=s['domain'], subPath=s['sub_path'], subURI=public_subscription_url(s),
        subCertFile=cert+'fullchain.pem', subKeyFile=cert+'privkey.pem',
        subEncrypt=True, subEnableRouting=True, subRoutingRules=deeplink('happ'),
        subIncyEnableRouting=True, subIncyRoutingRules=deeplink('incy'),
        subHappAutoDetect=True, subHappTunType='xray', subHappLocalProxyAuth='auto',
        subIncyAppAutoDetect=True,
        subJsonEnable=False, subJsonAutoDetect=False, subClashEnable=False,
        webListen='127.0.0.1', trustedProxyCIDRs='127.0.0.1/32')
    api.call('setting/update', settings)
    from .subscriptions import verify_settings
    verify_settings(s, api.call('setting/all', {}, method='POST'))
    # Keep the stock databases from the SHA256-pinned 3x-ui archive. Happ/INCY
    # profiles use their separately pinned DigneZzZ mobile datasets.
    geodata_root = Path('/usr/local/x-ui/bin')
    for name, expected in lock['server_geodata']['files'].items():
        require(digest(geodata_root/name) == expected, 'Unexpected server geodata: '+name)
    verify_server_geodata(geodata_root)
    view = api.call('xray/', {}, method='POST')
    if isinstance(view, str):
        view = json.loads(view)
    xray = view['xraySetting']
    if isinstance(xray, str):
        xray = json.loads(xray)
    api.call('xray/update', {'xraySetting': json.dumps(server_template(xray, s.get('warp_mode', 'install')))}, form=True)
    require(not api.call('inbounds/list'), 'Fresh panel contains pre-existing inbounds')
    s['xray_bin'] = '/usr/local/x-ui/bin/xray-linux-' + s['arch']
    keys = run(s['xray_bin'], 'x25519')
    private = re.search(r'PrivateKey:\s*(\S+)', keys)
    public = re.search(r'(?:Password(?: \(PublicKey\))?|PublicKey):\s*(\S+)', keys)
    require(private is not None and public is not None, 'Unknown Xray x25519 output')
    s['reality_private'] = private.group(1)
    s['reality_public'] = public.group(1)
    s['short_id'] = token(8)
    register_secrets(s['reality_private'], s['reality_public'], s['short_id'])
    save(STATE/'state.json',s)
    api.call('inbounds/add', inbound(s['domain'], s['reality_private'], s['reality_public'], s['short_id']))
    ensure_admin(s, api, lambda state: save(STATE/'state.json', state))
    run('systemctl','restart','x-ui')
    wait_for(lambda: request(s['domain'],s['sub_port'],s['sub_path']+'missing')[0] in (400,404), 'TLS subscriptions')
    verify_admin_runtime(s, json.loads(Path('/usr/local/x-ui/bin/config.json').read_text()))
    verify_admin_subscriptions(s)
    s['xray_version'] = run(s['xray_bin'], 'version').splitlines()[0]
    s['xui_version'] = lock['xui_version']

SSH_JAIL = '/etc/fail2ban/jail.d/selfsni-ssh.local'


def ssh_jail(s):
    return '[sshd]\nenabled = true\nbackend = systemd\nport = ' + ','.join(map(str, s['ssh_ports'])) + '\n'


def security(s):
    stage('Official 3x-ui Fail2ban integration + SSH jail')
    # Upstream removes [3x-ipl] from these shared files before creating its jail.
    for name in ('/etc/fail2ban/jail.conf', JAIL_LOCAL):
        path = host(name)
        if path.exists():
            require(not re.search(r'^\s*\[3x-ipl\]', path.read_text(errors='replace'), re.M),
                    f'Обнаружен сторонний jail [3x-ipl] в {name}')
    for name in IPLIMIT_FILES:
        path = host(name)
        require(not path.is_symlink() and (not path.exists() or path.is_file()),
                f'Некорректный файл Fail2ban: {name}')

    ssh_path = host(SSH_JAIL)
    content = ssh_jail(s)
    if (ssh_path.is_symlink() or not ssh_path.is_file() or ssh_path.read_text() != content or
            (ssh_path.stat().st_mode & 0o777) != 0o644):
        atomic_write(ssh_path, content, 0o644)
    run('systemctl', 'enable', '--now', 'fail2ban')
    wait_for(lambda: run('fail2ban-client', 'ping'), 'Fail2ban')
    if s['xui_version'] == 'v3.12.0':
        # The installed CLI on a v0.4.6 resume predates Bob's explicit opt-in.
        run('bash', ROOT / 'vendor/3x-ui/x-ui.sh', 'setup-fail2ban', '--enable', timeout=300)
    else:
        run('/usr/bin/x-ui', 'setup-fail2ban', timeout=300)
    run('fail2ban-client', 'reload', '--if-exists', 'sshd')
    for jail in ('sshd', '3x-ipl'):
        run('fail2ban-client', 'status', jail)


def repair_fail2ban_checkpoint(s):
    if s['xui_version'] != 'v3.12.0' or 'fail2ban' not in s['security_steps']:
        return
    try:
        for jail in ('sshd', '3x-ipl'):
            run('fail2ban-client', 'status', jail)
    except CommandError:
        security(s)


def acme_reachability(url):
    """Diagnostic only: an answer from the ACME directory, with normal TLS verification."""
    try:
        with urllib.request.urlopen(url, timeout=15) as response:
            return f'HTTP {response.status}'
    except urllib.error.HTTPError as error:
        return f'HTTP {error.code}'
    except (OSError, ValueError) as error:
        reason = getattr(error, 'reason', error)
        return 'нет ответа (' + type(reason).__name__ + ')'


def renewal_failure(kind, output, attempts, step):
    where = f' Последний запрос ACME: {step}.' if step else ''
    if kind == 'transient':
        reach = ', '.join(f'{name} — {acme_reachability(url)}' for name, url in ACME_DIRECTORIES)
        text = ('Проверка автоматического продления сертификата НЕ выполнена: тестовый сервер '
                'Let’s Encrypt (staging) временно недоступен (сбой соединения или перегрузка «Service '
                f'busy»), попыток: {attempts}.{where} '
                f'Доступность каталогов ACME сейчас: {reach}. Боевой сертификат выпущен и не изменён, '
                'но продление не подтверждено. Запустите установщик повторно позже: он продолжит этап '
                'защиты без перевыпуска сертификата и без переустановки панели.')
    elif kind == 'hook':
        text = ('Тестовое продление получено, но deploy hook Bob (nginx -t, reload nginx, restart x-ui) '
                'завершился ошибкой. Это не сбой Let’s Encrypt: проверьте `nginx -t` и '
                '`systemctl status x-ui`, затем запустите установщик повторно.')
    elif kind == 'validation':
        text = ('Тестовое продление отклонено: Let’s Encrypt не подтвердил домен через HTTP-01 '
                f'({ACME_WEBROOT}). {explain_certbot(output)}{where}')
    elif kind == 'tls':
        text = ('TLS-сертификат сервера Let’s Encrypt не прошёл проверку (возможен перехват трафика). '
                'Повтор не выполнялся.' + where)
    else:
        text = ('Проверка продления сертификата (certbot renew --dry-run) завершилась ошибкой. '
                + explain_certbot(output) + where)
    return InstallError(text + ' Подробности: /var/log/letsencrypt/letsencrypt.log и ' + str(DIAGNOSTIC_LOG))


def pause(seconds):
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        time.sleep(min(1, left))
        if UI:
            UI.pulse()


def certbot_log_mark():
    try:
        info = CERTBOT_LOG.stat()
    except OSError:
        return None
    return info.st_ino, info.st_size


def certbot_log_since(mark):
    """What one certbot run wrote, whether or not certbot rotated the log."""
    try:
        with CERTBOT_LOG.open('rb') as log:
            info = os.fstat(log.fileno())
            # A new inode (rotated) or a shorter file (truncated in place) is read whole.
            if mark and info.st_ino == mark[0] and info.st_size >= mark[1]:
                log.seek(mark[1])
            return log.read().decode('utf-8', errors='replace')
    except OSError:
        return ''


def renewal_command(domain):
    # tools/check_certbot_cli.py runs this exact line against packaged certbot in CI.
    return ('certbot', 'renew', '--dry-run', '--cert-name', domain, '--no-directory-hooks',
            '--deploy-hook', RENEW_HOOK, '--run-deploy-hooks', '--no-random-sleep-on-renew')


def renew_hook(s, clock=time.monotonic, sleep=pause, jitter=random.uniform):
    write(RENEW_HOOK, RENEW_HOOK_SCRIPT, 0o700)
    check_renewal_config(s['domain'])
    # All services use the live certificate path directly; no stale copies.
    # Only Bob's lineage (--cert-name) and only Bob's hook run: directory hooks
    # are disabled and the same file is named explicitly. Real renewals by
    # certbot.timer run it from renewal-hooks/deploy. A dry run uses ACME staging
    # and writes neither live/ nor renewal/ (no --deploy-hook is saved), so a
    # repeat is safe; only failures classified as transient are repeated.
    command = renewal_command(s['domain'])
    deadline = clock() + RENEWAL_BUDGET
    for attempt in range(1, RENEWAL_ATTEMPTS + 1):
        mark = certbot_log_mark()
        try:
            output = run(*command, timeout=min(RENEWAL_ATTEMPT_TIMEOUT, deadline - clock()))
        except CommandError as error:
            kind = classify_renewal(error.output, error.timed_out)
            step = acme_step(certbot_log_since(mark))
            delay = RENEWAL_BACKOFF * 2 ** (attempt - 1)
            delay += jitter(0, delay / 2)
            if kind != 'transient' or attempt == RENEWAL_ATTEMPTS or \
                    clock() + delay + RENEWAL_MIN_ATTEMPT > deadline:
                raise renewal_failure(kind, error.output, attempt, step) from error
            message = (f'Проверка продления: временная ошибка ACME staging'
                       f'{" (" + step + ")" if step else ""}; попытка {attempt + 1}/{RENEWAL_ATTEMPTS} '
                       f'через {round(delay)} с')
            stage(message)
            if UI:
                UI.note(message)
            sleep(delay)
            continue
        hook = deploy_hook_result(output, certbot_log_since(mark), RENEW_HOOK)
        if hook == 'failed':
            raise renewal_failure('hook', output, attempt, None)
        require(hook == 'ran', 'Запуск deploy hook Bob при тестовом продлении не подтверждён '
                               f'({hook}); продление не подтверждено')
        # The proven hook has just written RELOAD_STAMP; from now on certbot.service
        # repeats it after a renewal until it succeeds.
        require(Path(RELOAD_STAMP).is_file(), 'Deploy hook Bob не записал отметку перезагрузки TLS')
        write(RETRY_DROPIN, retry_dropin(s['domain']), 0o644)
        run('systemctl', 'daemon-reload')
        require(RETRY_DROPIN in run('systemctl', 'show', 'certbot.service', '--property=DropInPaths',
                                    '--value'), 'systemd не применил повтор deploy hook для certbot.service')
        s['renewal_check'] = {'status': 'PASS', 'attempts': attempt,
                              'checked_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
        return


def install_doctor(s):
    s['doctor_cli'] = install_doctor_cli()
    if UI and s['doctor_cli']['status'] in DOCTOR_NOTES:
        UI.note(DOCTOR_NOTES[s['doctor_cli']['status']])


def preflight_log(message):
    """Minimal root-only record of a refusal that happened before any state existed.

    Holds the reason and what preflight observed (listeners, UFW rules); no
    credentials exist at that point and the text is redacted anyway. The system
    configuration is not touched. Returns the path, or None when it cannot be written.
    """
    if os.geteuid() != 0:
        return None
    path = DIAGNOSTIC_LOG.parent / PREFLIGHT_LOG_NAME
    stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    try:
        version = (ROOT / 'VERSION').read_text().strip()
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            return None
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a') as log:
            os.fchmod(fd, 0o600)
            log.write(f'[{stamp}] Bob Auto Xray {version}: установка отклонена на этапе проверки системы\n'
                      + redact(message) + '\n' +
                      ''.join('  ' + redact(line) + '\n' for line in TRACE) + '\n')
    except OSError:
        return None
    return path


def secure(s):
    """SECURITY with a checkpoint after every step; a resume repeats only unfinished steps."""
    actions = {'fail2ban': security, 'renewal': renew_hook,
               'firewall': lambda state: firewall(state, public=True), 'doctor': install_doctor}
    done = s.setdefault('security_steps', [])
    for name in SECURITY_STEPS:
        if name not in done:
            actions[name](s)
            done.append(name)
            save(STATE/'state.json', s)

def main():
    global LOG_ENABLED, UI
    owns_state = False
    checking = False  # the system check has started and no state exists yet
    state = None
    parser = argparse.ArgumentParser(description='Bob Auto Xray: автоматическая настройка VPN-сервера')
    parser.add_argument('--domain')
    parser.add_argument('--email', default='')
    parser.add_argument('--ssh-port', type=int)
    warp_flags = parser.add_mutually_exclusive_group()
    warp_flags.add_argument('--adopt-warp', action='store_true')
    warp_flags.add_argument('--no-warp', action='store_true')
    parser.add_argument('--preflight-only', action='store_true')
    args = parser.parse_args()
    # --domain means "no questions": a change that needs consent is then refused, not asked.
    interactive = not args.domain
    explicit_warp_mode = args.adopt_warp or args.no_warp
    args.warp_mode = 'adopt' if args.adopt_warp else 'skip' if args.no_warp else None
    UI = InstallerUI()
    configure_activity(UI.pulse)
    try:
        resume_preview = load(STATE) if not args.preflight_only else None
        if resume_preview and not args.domain:
            args.domain = resume_preview['domain']
            UI.note(f'Продолжаем сохранённую установку для {args.domain}. Параметры будут использованы повторно.')
        if resume_preview and not explicit_warp_mode:
            args.warp_mode = warp_mode(resume_preview)
        if not args.domain:
            version = (ROOT/'VERSION').read_text().strip()
            interactive_wizard(args, version)
        else:
            args.domain = fqdn(args.domain)
        if args.warp_mode is None:
            args.warp_mode = 'install'
        args.adopt_warp = args.warp_mode == 'adopt'
        lock = verify_bundle(args.warp_mode)
        late_preview = bool(resume_preview) and resume_preview.get('stage') in LATE_RESUME_STAGES
        # A late resume never touches the menu; WARP is only health-checked.
        if not args.preflight_only and args.warp_mode in ('install', 'adopt') and not late_preview:
            check_official_menu(lock)
        if args.preflight_only:
            UI.stage(1, 13, 'Проверка системы')
            checked = preflight(args)
            UI.stage(1, 13, 'Проверка системы', 'ok')
            for line in compatibility_notes(checked):
                UI.note(line)
            for item in checked.get('consent_required', []):
                UI.note('⚠ Потребуется подтверждение при установке: ' + item)
            decision = checked.get('ipv6_preflight', {})
            if ipv6_mode(decision) != 'managed':
                UI.note(ipv6_notes(decision)[0])
            decision = checked.get('bbr_preflight', {})
            if bbr_mode(decision) != 'managed':
                UI.note(bbr_notes(decision)[0])
            UI.note('Проверка пройдена. Система не изменена.')
            return
        with InstallerLock(INSTALL_LOCK):
            previous = load(STATE)
            if previous:
                previous = upgrade_legacy_apt_failure(previous, STATE, CONTROLLED_PATHS)
                previous = validate_resume(previous, args.domain, args.warp_mode)
                require(not args.email or args.email == previous.get('email', ''),
                        'Для продолжения используйте исходный Let’s Encrypt email')
                args.email = previous.get('email', '')
                UI.completed = {'APT_UPDATE': 1, 'APT_UPGRADE': 2, 'APT_INSTALL': 3, 'FIREWALL': 5,
                                'WARP': 6, 'CERTIFICATE': 7, 'SECURITY': 10,
                                'ACCEPTANCE': 11}.get(previous.get('stage'), 0)
            late = bool(previous) and previous.get('stage') in LATE_RESUME_STAGES
            UI.stage(1, 13, 'Проверка системы')
            checking = True
            if late:
                stage('Preflight: saved state against installed certificate, nginx, panel, Xray')
                s = late_resume_preflight(args, previous)
            else:
                stage('Preflight: OS, ownership, SSH, listeners, DNS, network')
                s = preflight(args, previous)
            s['email'] = args.email
            UI.stage(1, 13, 'Проверка системы', 'ok')
            if not late:  # a late resume reuses the saved state and surveys nothing anew
                for line in compatibility_notes(s):
                    UI.note(line)
            # Asked before anything is created or changed; a refusal leaves no state behind.
            approve_changes(s, (previous or {}).get('approved_changes', []), interactive)
            os.umask(0o077)
            if previous:
                s['status'] = 'INSTALLING'
            else:
                absent = [path for path in CONTROLLED_PATHS if not Path(path).exists()]
                s = initialize(s, absent)
                STATE.mkdir(mode=0o700, exist_ok=True)  # preflight accepts only an empty directory
                STATE.chmod(0o700)
            owns_state = True
            LOG_ENABLED = True
            configure_diagnostics(DIAGNOSTIC_LOG, (s['username'], s['password'],
                                                   s['panel_path'], s['sub_path']))
            if late:
                register_secrets(*saved_secrets(s))
            save(STATE/'state.json',s)
            packages = ['nginx','certbot','php-fpm','php-cli','curl','openssl','ufw',
                        'fail2ban','nftables','python3','python3-systemd','gnupg',
                        'ca-certificates','dnsutils','bc','jq','qrencode','git','iproute2','kmod']
            apt = AptRunner(run, notify=UI.note)
            resume_target = s.get('stage')

            def pending(name):
                # Stages before the resume target are complete and are never repeated.
                return STAGES.index(name) >= STAGES.index(resume_target)
            apt_steps = [('APT_UPDATE', 2, 'Обновление списка пакетов', apt.update),
                         ('APT_UPGRADE', 3, 'Обновление Ubuntu', apt.upgrade),
                         ('APT_INSTALL', 4, 'Установка зависимостей', lambda: apt.install(packages))]
            resume_index = next((i for i, item in enumerate(apt_steps)
                                 if item[0] == s.get('stage')), len(apt_steps))
            for name, number, label, action in apt_steps[resume_index:]:
                checkpoint(STATE, s, name)
                if name == 'APT_UPGRADE' and s['warp_mode'] == 'adopt':
                    # A global upgrade may replace and restart the operator's WARP package.
                    UI.stage(number, 13, 'Обновление Ubuntu пропущено для существующего WARP', 'skipped')
                else:
                    UI.stage(number, 13, label)
                    action()
                    UI.stage(number, 13, label, 'ok')
                checkpoint(STATE, s, name, completed=True)
            if Path('/var/run/reboot-required').exists():
                UI.note('Ubuntu сообщает о необходимости reboot; автоматическая перезагрузка отключена.')
            with tempfile.TemporaryDirectory(prefix='selfsni-') as wd:
                work = Path(wd)
                if pending('BBR'):
                    checkpoint(STATE, s, 'BBR'); UI.stage(5, 13, 'Системные настройки: IPv6, TCP BBR/FQ, swap')
                    # All three are optional and independent: none undoes another, and
                    # each raises only when its own rollback failed (unknown host state)
                    # or, for IPv6, when its public exposure cannot be excluded.
                    s['bbr'] = bbr.apply()
                    s['swap'] = swap.apply()
                    checkpoint(STATE, s, 'BBR')
                    s['ipv6'] = ipv6.apply(s['domain'], fwpolicy.published_ports(s))
                    checkpoint(STATE, s, 'BBR', True)
                    report_system(s)
                    UI.stage(5, 13, 'Системные настройки', 'ok')
                elif not late:
                    # A reboot between attempts can re-enable IPv6 on the interface while the
                    # persisted files stay intact; restore the runtime policy before acceptance.
                    # A late resume has verified it read-only in late_resume_preflight().
                    # The mode chosen at BBR is kept: Bob never takes over IPv6 mid-install.
                    if ipv6_mode(s.get('ipv6', {})) == 'managed':
                        s['ipv6'], _ = ipv6.configure(s['domain'])
                    else:
                        ipv6.check_exposure(fwpolicy.published_ports(s))
                if pending('FIREWALL'):
                    # Idempotent: a resumed run adds only the rules that are still missing.
                    checkpoint(STATE, s, 'FIREWALL'); UI.stage(6, 13, 'Настройка сетевой защиты')
                    firewall(s); checkpoint(STATE, s, 'FIREWALL', True)
                    UI.stage(6, 13, 'Настройка сетевой защиты', 'ok')
                if pending('WARP'):
                    checkpoint(STATE, s, 'WARP')
                    if s['warp_mode'] == 'skip':
                        UI.stage(7, 13, 'WARP пропущен', 'skipped')
                    else:
                        UI.stage(7, 13, 'Проверка WARP' if s['warp_mode'] == 'adopt' else 'VPS-Server-Menu и WARP')
                        if s['warp_mode'] == 'adopt':
                            adopt_warp(s, lock, work)
                        else:
                            install_warp(s, lock, work)
                        UI.stage(7, 13, 'WARP', 'ok')
                    checkpoint(STATE, s, 'WARP', True)
                elif s['warp_mode'] == 'adopt' and resume_target == 'CERTIFICATE':
                    adopt_warp(s, lock, work)
                elif s['warp_mode'] != 'skip':
                    s['warp_health'] = menu_warp.health()
                if pending('CERTIFICATE'):
                    checkpoint(STATE, s, 'CERTIFICATE'); UI.stage(8, 13, 'Получение SSL-сертификата')
                    certificate(s,s['email']); checkpoint(STATE, s, 'CERTIFICATE', True)
                    UI.stage(8, 13, 'Получение SSL-сертификата', 'ok')
                if pending('NGINX_PORTAL'):
                    checkpoint(STATE, s, 'NGINX_PORTAL'); UI.stage(9, 13, 'Настройка nginx и страницы входа')
                    decoy(s); checkpoint(STATE, s, 'NGINX_PORTAL', True)
                    UI.stage(9, 13, 'Настройка nginx и страницы входа', 'ok')
                if pending('PANEL'):
                    checkpoint(STATE, s, 'PANEL'); UI.stage(10, 13, 'Установка панели 3x-ui')
                    panel(s,lock,work); checkpoint(STATE, s, 'PANEL', True)
                    UI.stage(10, 13, 'Установка панели 3x-ui', 'ok')
                if late:
                    repair_fail2ban_checkpoint(s)
                if pending('SECURITY'):
                    checkpoint(STATE, s, 'SECURITY'); UI.stage(11, 13, 'Защита и продление сертификата')
                    secure(s)
                    checkpoint(STATE, s, 'SECURITY', True)
                    UI.stage(11, 13, 'Защита и продление сертификата', 'ok')
                checkpoint(STATE, s, 'ACCEPTANCE'); UI.stage(12, 13, 'Проверка результата')
                from .acceptance import verify
                if late and s['xray_sha256'] != pinned_xray_spec(lock, s['arch'])['binary_sha256']:
                    # Not upgraded here: Xray is a finished stage, and installed nodes
                    # are never upgraded automatically.
                    UI.note(f'Xray на сервере ({s["xray_version"].split()[1]}) отличается от закреплённого '
                            f'в этом релизе ({XRAY_VERSION[1:]}). При продолжении установки ядро '
                            'не обновляется; acceptance проверяет ядро, установленное ранее.')
                report = verify(s, installed_xray=late)
                save(STATE/'acceptance.json',report)
                require(all(x['passed'] for x in report['checks']),
                        'Acceptance failed; inspect /var/lib/selfsni/acceptance.json')
                checkpoint(STATE, s, 'ACCEPTANCE', True)
                UI.stage(12, 13, 'Проверка результата', 'ok')
                s['status'] = 'HEALTHY_LOCAL'; s['stage'] = 'HEALTHY_LOCAL'
                s['last_completed_stage'] = 'HEALTHY_LOCAL'
                s.pop('failure', None)
                s['versions'] = run('dpkg-query','-W',*version_packages(s['warp_mode']))
                save(STATE/'state.json',s)
                (STATE/'FAILED').unlink(missing_ok=True)
                UI.stage(13, 13, 'Готово', 'ok')
        configure_activity(None)
        UI.success(s)
    except (InstallError, OSError, ValueError, KeyError, KeyboardInterrupt) as e:
        configure_activity(None)
        message = 'Установка прервана пользователем (Ctrl+C)' if isinstance(e, KeyboardInterrupt) else redact(str(e))
        stage('FAILED: ' + message)
        if owns_state:
            current = locals().get('s', state)
            if current:
                fail(STATE, current, message)
            write(STATE/'FAILED', message+'\n')
        if owns_state:
            log = DIAGNOSTIC_LOG
        elif args.preflight_only:
            log = 'не создаётся (--preflight-only ничего не записывает)'
        else:
            # A refusal of the system check is recorded; a cancelled wizard or Ctrl+C is not.
            recorded = checking and not isinstance(e, KeyboardInterrupt)
            log = (preflight_log(message) if recorded else None) or 'не создан (preflight)'
        if UI:
            UI.failure(message, log)
        raise SystemExit(130 if isinstance(e, KeyboardInterrupt) else 1)

if __name__ == '__main__':
    main()
