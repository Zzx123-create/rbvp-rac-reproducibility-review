"""Mutual TLS for a closed experimental network, and measurement helpers."""

import datetime as dt
import http.client
import ipaddress
import json
import os
import platform
import socket
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

try:
    import psutil
except ImportError:
    psutil = None
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

LIMIT = 4 * 1024 * 1024
ROLES = ('registry', 'gateway', 'holder', 'operator')


def ms(start):
    return (time.perf_counter_ns() - start) / 1_000_000


def json_bytes(data):
    return json.dumps(data, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()


def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write_private(path, data):
    path = Path(path)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as out:
        out.write(data)


def host_info():
    if psutil is None:
        process_cpu = time.process_time()
        memory = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES')
        rss = None
        cpus = os.cpu_count()
    else:
        process = psutil.Process()
        cpu = process.cpu_times()
        process_cpu = cpu.user + cpu.system
        memory = psutil.virtual_memory().total
        rss = process.memory_info().rss
        cpus = psutil.cpu_count()
    model_file = Path('/proc/device-tree/model')
    model = model_file.read_bytes().decode(errors='replace').strip('\0') if model_file.exists() else ''
    packages = {}
    for name in ('anoncreds', 'cryptography', 'psutil', 'scikit-learn'):
        try:
            packages[name] = version(name)
        except PackageNotFoundError:
            packages[name] = None
    return {'node': platform.node(), 'os': platform.platform(), 'architecture': platform.machine(),
            'board_model': model, 'python': platform.python_version(), 'openssl': ssl.OPENSSL_VERSION,
            'cpus': cpus, 'memory_bytes': memory,
            'process_cpu_s': process_cpu, 'process_rss_bytes': rss,
            'packages': packages}


def provision_certificates(directory, hosts):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'RBVP-RAC lab CA')])

    def builder(subject, issuer, key):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30)))

    ca = builder(ca_name, ca_name, ca_key).add_extension(x509.BasicConstraints(ca=True, path_length=0), True).sign(ca_key, hashes.SHA256())
    write_private(directory / 'ca.pem', ca.public_bytes(serialization.Encoding.PEM))
    names = [x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]
    for host in hosts:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            names.append(x509.DNSName(host))
    for role in ROLES:
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, role)])
        purposes = [ExtendedKeyUsageOID.CLIENT_AUTH]
        if role in ('gateway', 'registry'):
            purposes.append(ExtendedKeyUsageOID.SERVER_AUTH)
        cert = (builder(name, ca_name, key).add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                .add_extension(x509.ExtendedKeyUsage(purposes), False)
                .add_extension(x509.SubjectAlternativeName(names), False).sign(ca_key, hashes.SHA256()))
        write_private(directory / f'{role}.pem', cert.public_bytes(serialization.Encoding.PEM))
        write_private(directory / f'{role}.key', key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def tls_context(tls_dir, role, server=False):
    directory = Path(tls_dir)
    purpose = ssl.Purpose.CLIENT_AUTH if server else ssl.Purpose.SERVER_AUTH
    ctx = ssl.create_default_context(purpose, cafile=str(directory / 'ca.pem'))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if server:
        ctx.options |= ssl.OP_NO_TICKET
    ctx.load_cert_chain(str(directory / f'{role}.pem'), str(directory / f'{role}.key'))
    return ctx


class Client:
    def __init__(self, address, context, cold=False, timeout=15):
        self.host, port = address.rsplit(':', 1)
        self.port = int(port)
        self.context, self.cold, self.timeout = context, cold, timeout
        self.conn = None
        self.last_used = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None
        self.last_used = None

    def call(self, path, payload=None):
        data = json_bytes(payload) if payload is not None else None
        start = time.perf_counter_ns()
        handshake = 0.0
        try:
            # The lab service closes idle connections after 15 seconds. Reopen
            # before sending an operation, especially between exposure trials.
            if self.last_used is not None and time.monotonic() - self.last_used >= 10:
                self.close()
            if self.conn is None or self.conn.sock is None:
                self.close()
                self.conn = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=self.timeout)
                self.conn.connect()
                handshake = ms(start)
            protocol = self.conn.sock.version()
            self.conn.request('POST' if data is not None else 'GET', path, body=data,
                              headers={'Content-Type': 'application/json'})
            response = self.conn.getresponse()
            body = response.read(LIMIT + 1)
            if len(body) > LIMIT:
                raise ValueError('Response exceeds lab body limit')
            decoded = json.loads(body)
            if response.status != 200:
                raise RuntimeError(f'{path} HTTP {response.status}: {decoded.get("error")}')
            self.last_used = time.monotonic()
            return decoded, {'wall_ms': ms(start), 'tcp_tls_connect_ms': handshake,
                             'request_json_bytes': len(data or b''), 'response_json_bytes': len(body), 'tls': protocol}
        except Exception:
            self.close()
            raise
        finally:
            if self.cold:
                self.close()


class RequestError(Exception):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


def require_role(peer, *roles):
    if peer not in roles:
        raise RequestError(403, 'role_not_authorized')


def serve(address, context, dispatch):
    host, port = address.rsplit(':', 1)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def setup(self):
            self.request.settimeout(15)
            super().setup()

        def log_message(self, *args):
            pass

        def do_GET(self):
            self.handle_request(False)

        def do_POST(self):
            self.handle_request(True)

        def handle_request(self, is_post):
            try:
                peer = dict(item[0] for item in self.connection.getpeercert()['subject']).get('commonName')
                data = None
                if is_post:
                    size = int(self.headers.get('Content-Length', '0'))
                    if not 0 < size <= LIMIT:
                        raise RequestError(413, 'invalid_body_size')
                    data = json.loads(self.rfile.read(size))
                    if not isinstance(data, dict):
                        raise ValueError('expected JSON object')
                result = dispatch(self.path, peer, data, self.client_address[0])
                status = 200
            except RequestError as exc:
                status, result = exc.status, {'error': str(exc)}
            except (ValueError, KeyError, TypeError):
                status, result = 400, {'error': 'invalid_request'}
            except Exception as exc:
                print(f'{self.path}: {type(exc).__name__}: {exc}', flush=True)
                status, result = 503, {'error': 'service_unavailable'}
            data_out = json_bytes(result)
            self.send_response(status)
            self.send_header('Content-Length', str(len(data_out)))
            self.send_header('Content-Type', 'application/json')
            if status != 200:
                self.close_connection = True
                self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(data_out)

    class Server(ThreadingHTTPServer):
        def process_request_thread(self, request, client_address):
            try:
                request.settimeout(15)
                request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                secure = context.wrap_socket(request, server_side=True)
            except (OSError, ssl.SSLError):
                self.shutdown_request(request)
                return
            super().process_request_thread(secure, client_address)

    with Server((host, int(port)), Handler) as server:
        print(f'Mutual TLS ready on {address}', flush=True)
        server.serve_forever()
