#!/usr/bin/env python3
"""E2 local npm registry server (R206 marker QE206-7C2D).

Reads state JSON on every request.  Serves one or more fixture packages plus
optional simple auth challenges and Vary / Cache-Control response headers.
Every request is logged (method, path, status, Authorization header, Accept,
npm-command) to the JSONL log given by --log.
"""
import argparse
import base64
import json
import os
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE_PATH = None
LOG_PATH = None
STATE_DIR = None
MARKER = 'QE206-7C2D'


def now_iso():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def load_state():
    with open(STATE_PATH, 'r', encoding='utf-8') as f:
        return json.load(f)


def log_row(row):
    with open(LOG_PATH, 'a', encoding='utf-8') as f:
        f.write(json.dumps(row, sort_keys=True) + '\n')


def install_v1_packument(p):
    keep = ('name', 'version', 'dist', 'dependencies', 'optionalDependencies',
            'devDependencies', 'peerDependencies', 'peerDependenciesMeta',
            'bundleDependencies', 'bundledDependencies', 'bin', 'directories',
            'scripts', 'hasInstallScript', 'os', 'cpu', 'libc', 'engines',
            'gypfile', 'deprecated', 'license', 'funding', '_hasShrinkwrap')
    vs = {}
    for ver, m in (p.get('versions') or {}).items():
        vs[ver] = {k: m[k] for k in keep if k in m}
    return {
        'name': p.get('name'),
        'dist-tags': p.get('dist-tags') or {},
        'modified': (p.get('time') or {}).get('modified') or now_iso(),
        'versions': vs,
    }


def full_packument(p):
    out = {
        '_id': p.get('name'),
        'name': p.get('name'),
        'dist-tags': p.get('dist-tags') or {},
        'versions': p.get('versions') or {},
        'time': p.get('time') or {},
        'license': p.get('license', 'MIT'),
        'description': p.get('description', 'Northvale fixture QE206-7C2D'),
        'readme': p.get('readme', ''),
        'maintainers': p.get('maintainers') or [{'name': 'northvale',
                                                  'email': 'northvale@example.invalid'}],
    }
    for k, v in (p.get('extra_full') or {}).items():
        out[k] = v
    return out


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'qe206-e2-registry/1.0'
    sys_version = ''

    def log_message(self, fmt, *args):
        return

    def _read_body(self):
        n = int(self.headers.get('Content-Length') or 0)
        return self.rfile.read(n) if n > 0 else b''

    def _send(self, status, body=b'', ctype='application/json', headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode('utf-8')
        elif isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        for k, v in (headers or {}).items():
            if v is not None:
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)
        return status

    def _cred(self, state, auth):
        if not auth:
            return None
        parts = auth.split(' ', 1)
        scheme = parts[0].lower()
        val = parts[1].strip() if len(parts) > 1 else ''
        exp_bearer = state.get('expected_bearer')
        exp_basic = state.get('expected_basic')
        if scheme == 'bearer':
            return 'bearer-ok' if exp_bearer and val == exp_bearer else 'bearer-other'
        if scheme == 'basic':
            try:
                raw = base64.b64decode(val).decode('utf-8', 'replace')
            except Exception:
                raw = '<unparsed>'
            if exp_basic and raw == exp_basic:
                return 'basic-ok'
            return 'basic-other:' + raw.split(':', 1)[0][:60]
        return 'scheme:' + scheme

    def _route(self, state, method, dec_path):
        if dec_path.startswith('/-/npm/v1/security/') or dec_path.startswith('/-/npm/v1/audit'):
            return 'audit'
        if method == 'POST':
            return 'post'
        tars = state.get('tarballs') or {}
        if dec_path in tars or dec_path.endswith('.tgz'):
            return 'tarball'
        pkgs = state.get('packages') or {}
        rel = dec_path.strip('/')
        if rel in pkgs or (rel and rel.split('/')[0] in pkgs):
            return 'packument'
        if dec_path.startswith('/-/'):
            return 'service'
        return 'other'

    def _auth_ok(self, state, route, auth):
        req = state.get('require_auth') or []
        if 'all' not in req and route not in req:
            return True
        if state.get('any_auth'):
            return bool(auth)
        if 'all' in req or route in req:
            if not auth:
                return False
            parts = auth.split(' ', 1)
            scheme = parts[0].lower()
            val = parts[1].strip() if len(parts) > 1 else ''
            if scheme == 'bearer' and state.get('expected_bearer') and val == state['expected_bearer']:
                return True
            if scheme == 'basic':
                try:
                    raw = base64.b64decode(val).decode('utf-8', 'replace')
                except Exception:
                    raw = ''
                if state.get('expected_basic') and raw == state['expected_basic']:
                    return True
            return False
        return True

    def _response_headers(self, state, route):
        hr = state.get('header_routes') or ['packument']
        h = {}
        if route in hr or 'all' in hr:
            if state.get('vary') is not None:
                h['Vary'] = state['vary']
            if state.get('cache_control') is not None:
                h['Cache-Control'] = state['cache_control']
            for k, v in (state.get('extra_headers') or {}).items():
                h[k] = v
        return h

    def _dispatch(self, state, method, dec_path, raw_path, query, body):
        route = self._route(state, method, dec_path)
        auth = self.headers.get('Authorization')
        if not self._auth_ok(state, route, auth):
            return self._send(401, {'error': 'unauthorized'}, headers={
                'WWW-Authenticate': 'Basic realm="Northvale"'}), route

        if dec_path in ('/-/ping', '/-/ping/'):
            return self._send(200, {'ok': True, 'marker': MARKER}), route
        if dec_path in ('/-/whoami',):
            return self._send(200, {'username': 'northvale'}), route

        if route == 'audit':
            hdr = self._response_headers(state, route)
            if state.get('audit') == 'advisory':
                adv = state.get('advisory') or {'northvale-demo': [{
                    'id': 1001, 'name': 'northvale-demo', 'severity': 'high',
                    'title': 'Northvale fixture advisory QE206-7C2D',
                    'url': 'https://example.invalid/advisory/1001',
                    'vulnerable_versions': '<2.0.0',
                    'cwe': ['CWE-79'],
                }]}
                return self._send(200, adv, headers=hdr), route
            return self._send(200, {}, headers=hdr), route

        if route == 'tarball':
            tars = state.get('tarballs') or {}
            spec = tars.get(dec_path)
            if spec is None:
                for k, v in tars.items():
                    if dec_path.endswith(k):
                        spec = v
                        break
            if spec is None:
                return self._send(404, {'error': 'not_found', 'path': dec_path}), route
            fp = spec['file']
            if not os.path.isabs(fp):
                fp = os.path.join(STATE_DIR, fp)
            with open(fp, 'rb') as f:
                data = f.read()
            return self._send(200, data, ctype='application/octet-stream',
                              headers=self._response_headers(state, route)), route

        pkgs = state.get('packages') or {}
        rel = dec_path.strip('/')
        if rel in pkgs:
            acc = self.headers.get('Accept') or ''
            hdr = self._response_headers(state, route)
            if 'install-v1' in acc:
                return self._send(200, install_v1_packument(pkgs[rel]),
                                  ctype='application/vnd.npm.install-v1+json',
                                  headers=hdr), route
            return self._send(200, full_packument(pkgs[rel]), headers=hdr), route
        if '/' in rel:
            pname, tail = rel.rsplit('/', 1)
            pp = pkgs.get(pname)
            if pp:
                if tail in (pp.get('versions') or {}):
                    return self._send(200, pp['versions'][tail],
                                      headers=self._response_headers(state, route)), route
                tagv = (pp.get('dist-tags') or {}).get(tail)
                if tagv and tagv in (pp.get('versions') or {}):
                    return self._send(200, pp['versions'][tagv],
                                      headers=self._response_headers(state, route)), route

        return self._send(404, {'error': 'not_found', 'path': dec_path}), route

    def _handle(self, method):
        state = load_state()
        raw = urllib.parse.urlsplit(self.path)
        raw_path = raw.path or '/'
        dec_path = urllib.parse.unquote(raw_path)
        query = urllib.parse.parse_qs(raw.query, keep_blank_values=True)
        body = self._read_body() if method in ('POST', 'PUT', 'PATCH') else b''
        auth = self.headers.get('Authorization')
        rec = {
            'ts': time.time(), 'iso': now_iso(), 'case': state.get('case'),
            'marker': MARKER, 'method': method, 'path': dec_path, 'raw_path': raw_path,
            'query': raw.query, 'status': None, 'route': None,
            'authorization': auth, 'cred': self._cred(state, auth),
            'accept': self.headers.get('Accept'), 'npm_command': self.headers.get('npm-command'),
            'user_agent': self.headers.get('User-Agent'), 'body_len': len(body),
            'body': body[:2000].decode('utf-8', 'replace') if body and len(body) <= 2000 else None,
        }
        try:
            status, route = self._dispatch(state, method, dec_path, raw_path, query, body)
            rec['status'] = status
            rec['route'] = route
        except Exception as e:  # noqa: BLE001
            rec['status'] = 500
            rec['error'] = repr(e)[:500]
            log_row(rec)
            self._send(500, {'error': 'server_error', 'detail': str(e)[:300]})
            return
        log_row(rec)

    def do_GET(self):
        self._handle('GET')

    def do_HEAD(self):
        self._handle('HEAD')

    def do_POST(self):
        self._handle('POST')

    def do_PUT(self):
        self._handle('PUT')

    def do_PATCH(self):
        self._handle('PATCH')

    def do_DELETE(self):
        self._handle('DELETE')


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    global STATE_PATH, LOG_PATH
    ap = argparse.ArgumentParser()
    ap.add_argument('--state', required=True)
    ap.add_argument('--log', required=True)
    ap.add_argument('--port', type=int, default=18443)
    a = ap.parse_args()
    global STATE_DIR
    STATE_PATH = os.path.abspath(a.state)
    STATE_DIR = os.path.dirname(STATE_PATH)
    LOG_PATH = os.path.abspath(a.log)
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    srv = Server(('127.0.0.1', a.port), Handler)
    print(json.dumps({'ok': True, 'port': a.port, 'pid': os.getpid(),
                      'state': STATE_PATH, 'log': LOG_PATH}), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == '__main__':
    main()
