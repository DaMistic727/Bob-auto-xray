#!/usr/bin/env python3
"""Linux CI only: pinned 3x-ui API in a temporary directory on loopback.
No installer, systemd, network/firewall configuration or VPS is used.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import ssl
import socket
import subprocess
import sys
import tarfile
import tempfile
import uuid
import zipfile
from unittest.mock import patch

from selfsni import cli as bob_cli
from selfsni.clients import (ensure_admin, read_clients, validate_admin,
                             snapshot_clients, cleanup_owned_client,
                             verify_admin_runtime, verify_admin_subscriptions)
from selfsni.core import (ROOT, download, free_port, json_obj, redact, register_secrets,
                          require, save, token, wait_for)
from selfsni.geodata import GEODATA_ASSETS, verify_server_geodata
from selfsni.provision import check_panel_settings, render
from selfsni.routing import TAG, inbound, server_template, deeplink
from selfsni.xray_pin import XRAY_COMMIT, XRAY_VERSION, pinned_xray_spec


def report_panel_failure(*logs):
    markers = ('xray config refused', 'failed to start', 'xray_lifecycle', '/panel/api/xray/update',
               'failed to load', 'permission denied', 'address already in use', 'failed to listen')
    for log in logs:
        fd = log.fileno()
        size = os.fstat(fd).st_size
        tail = os.pread(fd, 32768, max(0, size - 32768))
        relevant = [line for line in tail.decode(errors='replace').splitlines()
                    if any(marker in line.lower() for marker in markers)]
        for line in relevant[-12:]:
            print('3x-ui/Xray:', repr(redact(line)[:1000]), file=sys.stderr)


def allow_test_tcp443(*binaries):
    """Match the stock unit's bind capability on these verified temporary executables."""
    with socket.socket() as probe:
        try:
            probe.bind(('127.0.0.1', 443))
        except PermissionError:
            for binary in binaries:
                subprocess.run(['sudo', '-n', 'setcap', 'cap_net_bind_service=ep', str(binary)], check=True)


def wait_for_loopback_listeners(*ports):
    def ready():
        output = subprocess.check_output(['ss', '-H', '-lntp'], text=True)
        listeners = [line.split()[3] for line in output.splitlines()]
        for port in ports:
            matches = [address for address in listeners if address.endswith(f':{port}')]
            if matches and matches != [f'127.0.0.1:{port}']:
                raise RuntimeError(f'Unexpected TCP listeners on port {port}: {matches}')
        return all(f'127.0.0.1:{port}' in listeners for port in ports)

    # RestartXray starts the child but returns before the core binds its sockets.
    wait_for(ready, 'loopback TCP listeners on ' + ', '.join(map(str, ports)), attempts=6)


def main():
    lock = json.loads((ROOT/'versions.lock.json').read_text())
    with tempfile.TemporaryDirectory(prefix='bob-client-api-') as directory:
        root = Path(directory)
        archive_spec = lock['downloads']['x-ui-linux-amd64.tar.gz']
        archive = download(archive_spec['url'], root/'xui.tar.gz', archive_spec['sha256'])
        with tarfile.open(archive) as tf:
            for member in tf.getmembers():
                require((member.name == 'x-ui' or member.name.startswith('x-ui/')) and '..' not in Path(member.name).parts
                        and (member.isdir() or member.isfile()), 'Unsafe pinned archive member')
            tf.extractall(root)
        app = root/'x-ui'
        for name, expected in lock['server_geodata']['files'].items():
            require(hashlib.sha256((app/'bin'/name).read_bytes()).hexdigest() == expected,
                    'Pinned server GeoData checksum mismatch')
        core_spec = pinned_xray_spec(lock, 'amd64')
        core_archive = download(core_spec['url'], root/'xray.zip', core_spec['sha256'])
        with zipfile.ZipFile(core_archive) as zf:
            core = zf.read('xray')
        require(hashlib.sha256(core).hexdigest() == core_spec['binary_sha256'], 'Pinned Xray mismatch')
        xray = app/'bin/xray-linux-amd64'
        xray.write_bytes(core)
        xray.chmod(0o755)
        binary = app/'x-ui'
        allow_test_tcp443(binary, xray)
        version = subprocess.check_output([xray, 'version'], text=True).splitlines()[0]
        require(version.startswith(f'Xray {XRAY_VERSION[1:]} ') and XRAY_COMMIT in version.split(),
                'Unexpected running Xray version or commit')
        categories = verify_server_geodata(app/'bin')
        require('category-ads-all' in categories['geosite.dat'], 'Global advertising category missing')
        env = dict(os.environ, XUI_DB_FOLDER=str(root/'db'), XUI_BIN_FOLDER=str(app/'bin'),
                   XUI_LOG_FOLDER=str(root/'logs'))
        port, base = free_port({443, 62789}), '/'+token(24)+'/'
        def cli(*args):
            return subprocess.check_output([binary, 'setting', *args], env=env, cwd=app,
                                           stderr=subprocess.STDOUT, text=True)
        username, password = 'test-'+token(6), token(24)
        register_secrets(base.strip('/'), username, password)
        cli('-port', str(port), '-listenIP', '127.0.0.1', '-webBasePath', base,
            '-username', username, '-password', password)
        output = cli('-getApiToken')
        match = re.search(r'^apiToken:\s*(\S+)', output, re.M)
        require(match is not None, 'Pinned CLI token contract changed')
        bearer = match.group(1)
        register_secrets(bearer)
        class API:
            def call(self, endpoint, data=None, method=None, form=False):
                import urllib.parse
                headers = {'Authorization': 'Bearer '+bearer}
                if data is not None:
                    headers['Content-Type'] = ('application/x-www-form-urlencoded' if form else 'application/json')
                    data = urllib.parse.urlencode(data) if form else json.dumps(data)
                connection = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
                try:
                    connection.request(method or ('POST' if data is not None else 'GET'),
                                       base+'panel/api/'+endpoint, data, headers)
                    response = connection.getresponse()
                    body = json.loads(response.read())
                    success = body.get('success')
                    msg = body.get('msg', '')
                    require(response.status == 200 and success is True,
                            f'Pinned panel API {endpoint}: HTTP {response.status}, '
                            f'success={success is True}, msg={redact(msg)[:1000]!r}')
                    return body.get('obj')
                finally:
                    connection.close()
        api = API()
        with tempfile.TemporaryFile() as log:
            process = subprocess.Popen([binary, 'run'], env=env, cwd=app, stdout=log,
                                       stderr=log, start_new_session=True)
            try:
                wait_for(lambda: api.call('inbounds/list') == [], 'loopback panel API')
                # Nginx shadows exactly these pinned public sponsor routes.
                for path, expected in (('sponsors', 200), ('sponsors/logo/missing.png', 404)):
                    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
                    try:
                        connection.request('GET', base+path)
                        response = connection.getresponse()
                        body = response.read()
                    finally:
                        connection.close()
                    require(response.status == expected, 'Pinned sponsor route changed: '+path)
                    if expected == 200:
                        require('success' in json.loads(body), 'Pinned sponsors contract changed')
                def template():
                    view = json_obj(api.call('xray/', {}, method='POST'))
                    require(all(asset in view.get('geodataSources', []) for asset in GEODATA_ASSETS),
                            'Standard GeoData sources are missing from the panel')
                    return json_obj(view['xraySetting'])

                def save_and_readback(mode):
                    configured = server_template(template(), mode)
                    api.call('xray/update', {'xraySetting': json.dumps(configured)}, form=True)
                    after = template()
                    require(all(after.get(key) == configured[key] for key in ('routing', 'outbounds', 'geodata')),
                            f'Routing/outbounds/GeoData changed after real API save in {mode} mode')
                    return configured

                # Provision sets the template before creating its REALITY inbound.
                save_and_readback('skip')
                keys = subprocess.check_output([xray, 'x25519'], text=True)
                private = re.search(r'PrivateKey:\s*(\S+)', keys).group(1)
                public = re.search(r'(?:Password(?: \(PublicKey\))?|PublicKey):\s*(\S+)', keys).group(1)
                short_id = token(8)
                register_secrets(private, public, short_id)
                row = inbound('panel.test', private, public, short_id)
                row['listen'] = '127.0.0.1'  # Harness never exposes a public listener.
                proxy_socket = str(root/'proxy.sock')
                stream = json.loads(row['streamSettings'])
                stream['realitySettings']['target'] = proxy_socket
                row['streamSettings'] = json.dumps(stream)
                api.call('inbounds/add', row)
                state = {}
                ensure_admin(state, api, lambda value: save(root/'state.json', value))
                before = snapshot_clients(api)
                ensure_admin(state, api, lambda value: save(root/'state.json', value))
                require(snapshot_clients(api) == before, 'Repeated admin operation changed clients')
                original, _ = validate_admin(state, *read_clients(api), only_admin=True)
                api.call('inbounds/update/'+str(original['id']), original)
                validate_admin(state, *read_clients(api), only_admin=True)
                def check_runtime():
                    runtime = json.loads((app/'bin/config.json').read_text())
                    verify_admin_runtime(state, runtime)
                    reality = next(row for row in runtime['inbounds'] if row['tag'] == TAG)['streamSettings']
                    target = reality['realitySettings']
                    require(reality['security'] == 'reality' and target['target'] == proxy_socket
                            and target['xver'] == 1 and 'dest' not in target, 'REALITY runtime target changed')
                    return runtime

                # Acceptance saves with the REALITY listener already configured.
                # Apply each mode, then validate the configuration generated for the core.
                for mode in ('install', 'adopt', 'skip'):
                    configured = save_and_readback(mode)
                    runtime = check_runtime()
                    require(all(runtime[key] == configured[key] for key in ('routing', 'outbounds', 'geodata')),
                            f'Runtime routing/outbounds/GeoData differs in {mode} mode')
                    wait_for_loopback_listeners(port, 443, 62789)
                    subprocess.run([xray, 'run', '-test', '-config', str(app/'bin/config.json')],
                                   check=True, stdout=log, stderr=log)
                save_and_readback('skip')  # Acceptance's unchanged-template round trip.
                sub_port, sub_path = free_port({port, 443, 62789}), '/'+token(24)+'/'
                register_secrets(sub_path.strip('/'))
                settings = api.call('setting/all', {}, method='POST')
                subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1,DNS:panel.test','-keyout',str(root/'sub.key'),'-out',str(root/'sub.crt')],check=True,stdout=log,stderr=log)
                settings.update(subHappAutoDetect=True, subIncyAppAutoDetect=True, subEnableRouting=True, subRoutingRules=deeplink('happ'),
                                subIncyEnableRouting=True, subIncyRoutingRules=deeplink('incy'),
                                subHappTunType='xray', subHappLocalProxyAuth='auto',
                                subEnable=True, subListen='127.0.0.1', subPort=sub_port,
                                subPath=sub_path, subDomain='127.0.0.1', subURI='https://127.0.0.1'+sub_path, subEncrypt=True,
                                subCertFile=str(root/'sub.crt'), subKeyFile=str(root/'sub.key'),
                                webListen='127.0.0.1', trustedProxyCIDRs='127.0.0.1/32')
                api.call('setting/update', settings)
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=15)
                process = subprocess.Popen([binary, 'run'], env=env, cwd=app, stdout=log,
                                           stderr=log, start_new_session=True)
                wait_for(lambda: bool(api.call('inbounds/list')), 'persisted panel after restart')
                check_runtime()
                # `bob admin` reads this exact runtime format; a root-only copy stands in for
                # /usr/local/x-ui/bin/config.json because the harness does not run as root.
                node = root/'node'
                copy = node/'usr/local/x-ui/bin/config.json'
                copy.parent.mkdir(parents=True, mode=0o755)
                with patch.multiple(bob_cli, TRUSTED_ROOT=node, ROOT_UID=os.getuid(), CONFIG=copy):
                    for clients, expected in ((None, 'PASS'), ([], 'WARN')):
                        value = json.loads((app/'bin/config.json').read_text())
                        if clients is not None:
                            for row in value['inbounds']:
                                if row.get('port') == 443:
                                    row['settings']['clients'] = clients
                        save(copy, value)
                        require(bob_cli.runtime_admin(state['admin_client']['id'])[0] == expected,
                                'bob admin runtime check differs on real 3x-ui runtime: ' + expected)
                subprocess.run([str(app/'bin/xray-linux-amd64'), 'run', '-test', '-config',
                                str(app/'bin/config.json')], check=True, stdout=log, stderr=log)
                state.update(domain='127.0.0.1', sub_port=sub_port, sub_path=sub_path)
                def subscription(domain, port, path, headers):
                    connection = http.client.HTTPSConnection(domain, port, timeout=10, context=ssl.create_default_context(cafile=str(root/'sub.crt')))
                    try:
                        connection.request('GET', path, headers=headers)
                        response = connection.getresponse()
                        return response.status, dict((k.lower(),v) for k,v in response.getheaders()), response.read()
                    finally:
                        connection.close()
                try:
                    wait_for(lambda: (verify_admin_subscriptions(state, subscription), True)[1],
                             'permanent admin Happ/INCY subscriptions')
                except Exception:
                    verify_admin_subscriptions(state, subscription)
                    raise
                # The pinned Go TLS guard uses an HTTP/0.0 HTTPS upgrade for
                # plaintext. Inspect the wire status instead of requiring a
                # valid HTTP-client response from a deliberately wrong protocol.
                try:
                    with socket.create_connection(('127.0.0.1',sub_port),timeout=5) as plain:
                        plain.sendall(('GET '+sub_path+state['admin_client']['subId']+' HTTP/1.1\r\nHost: 127.0.0.1:'+str(sub_port)+'\r\nConnection: close\r\n\r\n').encode())
                        reply=b''
                        while b'\r\n\r\n' not in reply and len(reply)<8192:
                            chunk=plain.recv(1024)
                            if not chunk:break
                            reply+=chunk
                        status = re.search(rb'HTTP/[0-9.]+ ([0-9]{3})',reply)
                        tls_alert = reply.startswith(b'\x15\x03')
                        location=re.search(rb'(?im)^location: *([^\r\n]+)',reply)
                        expected_location=('https://127.0.0.1:'+str(sub_port)+sub_path+state['admin_client']['subId']).encode()
                        secure_upgrade=status and status.group(1)==b'307' and location and location.group(1)==expected_location
                        require(not reply or tls_alert or secure_upgrade or (status and status.group(1) in (b'400',b'403',b'404',b'426')),
                                'Subscription plaintext rejection unrecognized; prefix='+reply[:8].hex()+
                                '; status='+(status.group(1).decode() if status else 'none'))
                except OSError:
                    pass
                stored = api.call('setting/all', {}, method='POST')
                require(stored['subListen']=='127.0.0.1' and stored['subPort']==sub_port and stored['subCertFile']==str(root/'sub.crt'), 'Subscription binding/TLS readback failed')
                wait_for_loopback_listeners(port, 443, 62789, sub_port)
                status, _, html = subscription('127.0.0.1',sub_port,sub_path+state['admin_client']['subId']+'?html=1',{'Accept':'text/html'})
                require(status == 200, 'Subscription browser page unavailable')
                assets = re.findall(rb'(?:src|href)="([^"]+assets/[^"]+)"',html)
                require(assets and all(a.decode().startswith(sub_path) for a in assets), 'Subscription assets escaped secret prefix')
                for asset in assets:
                    require(subscription('127.0.0.1',sub_port,asset.decode(),{})[0] == 200, 'Subscription asset unavailable')
                # Real pinned HTTPS subscriptions through the production Nginx
                # Unix-socket/PROXY configuration, with no public TCP listener.
                proxy_values = dict(DOMAIN='127.0.0.1', SUB_PATH=sub_path, SUB_PORT=sub_port,
                                    PANEL_PATH=base, PANEL_NO_SLASH=base[:-1], AUTH='auth', STYLE='style', ICON='icon')
                conf = render('nginx-tls.conf', proxy_values)
                conf = conf.replace('/run/selfsni/nginx.sock', proxy_socket)
                conf = conf.replace('/etc/letsencrypt/live/127.0.0.1/fullchain.pem',str(root/'sub.crt'))
                conf = conf.replace('/etc/letsencrypt/live/127.0.0.1/privkey.pem',str(root/'sub.key'))
                for snippet in ('panel','subscription','fastcgi'):
                    conf = conf.replace('/etc/nginx/snippets/selfsni-'+snippet+'.conf',str(root/(snippet+'.conf')))
                (root/'panel.conf').write_text('return 503;')
                (root/'fastcgi.conf').write_text('return 200 "decoy";')
                proxy = render('nginx-subscription.conf',proxy_values).replace('/etc/ssl/certs/ca-certificates.crt',str(root/'sub.crt'))
                (root/'subscription.conf').write_text(proxy)
                (root/'nginx.conf').write_text('pid '+str(root/'nginx.pid')+'; error_log /dev/null crit; events {} http { access_log off; '+conf+' }')
                nginx = subprocess.Popen(['nginx','-p',str(root),'-c',str(root/'nginx.conf'),'-g','daemon off;'],stdout=log,stderr=log)
                try:
                    wait_for(lambda: Path(proxy_socket).exists(), 'Nginx subscription socket')
                    context = ssl.create_default_context(cafile=str(root/'sub.crt'))
                    with socket.create_connection(('127.0.0.1', 443), timeout=10) as raw:
                        with context.wrap_socket(raw, server_hostname='panel.test') as tls:
                            connection = http.client.HTTPConnection('127.0.0.1')
                            connection.sock = tls
                            try:
                                connection.request('GET', '/')
                                response = connection.getresponse()
                                require(response.status == 200 and response.read() == b'decoy',
                                        'REALITY TLS fallback through Nginx failed')
                            finally:
                                connection.close()

                    def through_proxy(domain, port, path, headers):
                        raw = socket.socket(socket.AF_UNIX);raw.settimeout(10);raw.connect(str(root/'proxy.sock'))
                        raw.sendall(b'PROXY TCP4 198.51.100.1 203.0.113.1 12345 443\r\n')
                        tls = ssl.create_default_context(cafile=str(root/'sub.crt')).wrap_socket(raw,server_hostname='127.0.0.1')
                        connection = http.client.HTTPConnection('127.0.0.1');connection.sock=tls
                        try:
                            connection.request('GET',path,headers=headers)
                            response=connection.getresponse()
                            return response.status,dict((k.lower(),v) for k,v in response.getheaders()),response.read()
                        finally:connection.close()
                    verify_admin_subscriptions(state,through_proxy,public=True)
                    status,h,body=through_proxy('127.0.0.1',443,base+'sponsors',{})
                    require(status==200 and h['content-type']=='application/json'
                            and json.loads(body)=={'success':True,'obj':{'sponsors':[]}},'Sponsors not blanked by Nginx')
                    require(through_proxy('127.0.0.1',443,base+'sponsors/logo/acme.png',{})[0]==404,'Sponsor logo reachable')
                    for missing in (sub_path,sub_path+'invalid','/assets/missing.js','/sub/invalid'):
                        require(through_proxy('127.0.0.1',443,missing,{})[0] in (400,404),'Unknown subscription route exposed')
                    status,_,html=through_proxy('127.0.0.1',443,sub_path+state['admin_client']['subId']+'?html=1',{'Accept':'text/html'})
                    require(status==200,'Proxied HTML subscription failed')
                    assets=re.findall(rb'(?:src|href)="([^"]+assets/[^"]+)"',html)
                    require(assets and all(a.decode().startswith(sub_path) for a in assets),'Unsafe proxied assets')
                    for asset in assets:
                        require(through_proxy('127.0.0.1',443,asset.decode(),{})[0]==200,'Proxied asset failed')
                finally:
                    nginx.terminate();nginx.wait(timeout=10)
                temporary = dict(state['admin_client'], id=str(uuid.uuid4()), subId=token(24),
                                 email='selfsni-e2e-'+token(6))
                register_secrets(temporary['id'], temporary['subId'], temporary['email'])
                protected = snapshot_clients(api)
                api.call('clients/add', {'client': temporary, 'inboundIds': [original['id']]})
                cleanup_owned_client(api, temporary, protected)
                validate_admin(state, *read_clients(api), only_admin=True)
                print('PASS: real API save/readback and pinned Xray runtime for install/adopt/skip; '
                      'loopback listeners; REALITY TLS fallback; GeoData; sponsor filtering; '
                      'Happ/INCY subscriptions; admin creation, idempotency and owned cleanup')
            except Exception:
                panel_log = root/'logs/3xui.log'
                if panel_log.is_file():
                    with panel_log.open('rb') as recent:
                        report_panel_failure(log, recent)
                else:
                    report_panel_failure(log)
                raise
            finally:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
        # A late resume re-reads the bootstrap settings after configure_panel()'s full
        # setting/update; the pinned CLI must still report them exactly once each.
        cli('-webCert', str(root/'sub.crt'), '-webCertKey', str(root/'sub.key'))
        check_panel_settings(cli('-getListen', '-getCert', '-show'), str(root/'sub.crt'),
                             str(root/'sub.key'), port, base)
        print('PASS: pinned x-ui settings readback after setting/update matches the late-resume check')


if __name__ == '__main__':
    main()
