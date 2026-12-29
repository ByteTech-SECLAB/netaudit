"""Granice połączeń pochodzących z odpowiedzi serwerów i wspólny limit czasu odczytu."""
from collections import Counter, defaultdict, deque
import concurrent.futures as cf
import contextvars
from contextlib import contextmanager
from functools import wraps
import ipaddress
import re
import socket
import threading
import time
from time import monotonic
import urllib.request
from urllib.parse import urljoin, urlsplit, urlunsplit


def _networks(values):
    for value in values:
        try:
            yield ipaddress.ip_network(value, strict=False)
        except ValueError:
            match = re.fullmatch(r"((?:[0-9]{1,3}\.){3})([0-9]{1,3})-([0-9]{1,3})", value)
            if match:
                prefix, lo, hi = match.groups()
                try:
                    yield from ipaddress.summarize_address_range(ipaddress.ip_address(prefix + lo),
                                                                 ipaddress.ip_address(prefix + hi))
                except ValueError:
                    pass


def _octet_ranges(value):
    """Granice czterech oktetów bez rozwijania zakresów na poszczególne adresy."""
    parts = value.split(".")
    if len(parts) != 4 or "-" not in value:
        return None
    bounds = []
    for part in parts:
        if not re.fullmatch(r"[0-9]{1,3}(?:-[0-9]{1,3})?", part):
            return None
        first, _, last = part.partition("-")
        lo, hi = int(first), int(last or first)
        if not 0 <= lo <= hi <= 255:
            return None
        bounds.append(range(lo, hi + 1))
    return tuple(bounds)


def _effective(addr):
    return getattr(addr, "ipv4_mapped", None) or addr


class ScanScope:
    """Nazwy podane przez DNS nie stanowią zgody na połączenia z siecią lokalną."""
    def __init__(self, targets=(), exclude=()):
        self.allowed = tuple(_networks(targets))
        self.denied = []
        self.ranges = []
        self.names = set()
        self._hosts = []
        self._lock = threading.Lock()
        self._addresses = None
        self._invalid = False
        for value in dict.fromkeys(exclude):
            try:
                self.denied.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                bounds = _octet_ranges(value)
                if bounds:
                    self.ranges.append(bounds)
                elif re.fullmatch(r"[a-zA-Z0-9.-]{1,254}", value) and re.search("[a-zA-Z]", value):
                    self._hosts.append(value)
                    self.names.add(value.lower().rstrip("."))
                else:
                    self._invalid = True

    def exclusion_addresses(self):
        """Rozwiąż tylko wykluczenia, raz na zadanie i poza wątkiem GUI."""
        with self._lock:
            if self._addresses is None and not self._invalid:
                denied = set()
                try:
                    for host in self._hosts:
                        answers = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
                        if not answers:
                            self._invalid = True
                            return None
                        for item in answers:
                            denied.add(_effective(ipaddress.ip_address(item[4][0])))
                except (OSError, ValueError):
                    self._invalid = True
                    return None
                self._addresses = frozenset(denied)
            return self._addresses

    @staticmethod
    def _in(addr, networks):
        mapped = getattr(addr, "ipv4_mapped", None)
        return any(addr in net or (mapped is not None and mapped in net) for net in networks)

    def excluded(self, ip, name=""):
        if (name or "").lower().rstrip(".") in self.names:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        if self._in(addr, self.denied):
            return True
        effective = _effective(addr)
        if effective.version == 4 and any(all(n in interval for n, interval in zip(effective.packed, bounds))
                                          for bounds in self.ranges):
            return True
        # Niepełna lista wykluczeń nie pozwala potwierdzić, że adres jest dozwolony.
        denied = self.exclusion_addresses()
        return denied is None or effective in denied

    def allows_dns(self, ip, name=""):
        if not isinstance(ip, str):
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        effective = _effective(addr)
        if effective.is_multicast or effective.is_unspecified or self.excluded(ip, name):
            return False
        public = (effective.is_global and not effective.is_loopback and not effective.is_link_local
                  and not getattr(effective, "is_site_local", False))
        return public or self._in(addr, self.allowed)


DEFAULT_SCOPE = ScanScope()


def origin(url):
    """Jeden punkt HTTP(S), bez danych logowania i niejednoznacznych postaci adresu."""
    if not url or len(url) > 8192 or "\\" in url or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        return None
    try:
        u = urlsplit(url)
        if (u.scheme not in ("http", "https") or not u.hostname or not u.netloc.isascii()
                or "@" in u.netloc or "%" in u.netloc or u.port == 0):
            return None
        return u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return None


def local_url(base, ref):
    """Zasoby i przekierowania muszą zachować protokół, host i port strony."""
    if not ref or len(ref) > 4096:
        return None
    try:
        url = urljoin(base, ref)
        target = origin(url)
        if not target or target != origin(base):
            return None
        u = urlsplit(url)
        return urlunsplit((u.scheme, urlsplit(base).netloc, u.path or "/", u.query, ""))
    except ValueError:
        return None


# Kontekst jest lokalny dla wątku. Wszystkie żądania zadania, także po przekierowaniu,
# dziedziczą adres już sprawdzonego hosta i sygnał przerwania.
web_ip = contextvars.ContextVar("web_ip", default=None)
web_cancelled = contextvars.ContextVar("web_cancelled", default=lambda: False)


# Terminy obejmują całą pracę na adresie, także po zmianie nazwy lub portu.
WEB_ENDPOINTS_PER_IP = 16
WEB_IP_SECONDS = 90
WEB_TOTAL_SECONDS = 600
PER_ADDRESS = 2
web_end = contextvars.ContextVar("web_end", default=None)


def web_timeout(timeout):
    end = web_end.get()
    return timeout if end is None else min(timeout, end - monotonic())


def web_stopped():
    return web_cancelled.get()() or web_timeout(1) <= 0


def bounded_web(fn):
    """Samodzielne wywołania też mają limit. Zagnieżdżenie go nie odnawia."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if web_end.get() is not None:
            return fn(*args, **kwargs)
        token = web_end.set(monotonic() + WEB_IP_SECONDS)
        try:
            return fn(*args, **kwargs)
        finally:
            web_end.reset(token)
    return wrapper


class WebBudget:
    """Wspólny termin obu etapów WWW. Komunikaty wysyła tylko wątek skanu."""
    def __init__(self, log=None, on_incomplete=lambda: None, deadline=None):
        self.log = log
        self.on_incomplete = on_incomplete
        self.end = monotonic() + WEB_TOTAL_SECONDS
        if deadline is not None:
            self.end = min(self.end, deadline)
        self.reported = set()

    def skipped(self, message):
        if message not in self.reported:
            self.reported.add(message)
            self.on_incomplete()
            if self.log:
                self.log(message)

    def expired(self):
        if monotonic() < self.end:
            return False
        self.skipped("Osiągnięto łączny limit czasu testów WWW.")
        return True

    def endpoints(self, hosts, endpoints_fn, cancelled):
        counts = Counter()
        for key, host in hosts.items():
            if cancelled() or self.expired():
                return
            ip = host["ip"]
            for port, urls in endpoints_fn(host):
                if cancelled() or self.expired():
                    return
                if counts[ip] >= WEB_ENDPOINTS_PER_IP:
                    self.skipped("Osiągnięto limit liczby testowanych stron WWW dla adresu: " + ip)
                    break
                counts[ip] += 1
                yield key, port, urls


def completed_jobs(jobs, workers, cancelled, budget):
    """Do dwóch zadań na IP, najwyżej workers aktywnych Future. Adresy obsługujemy na zmianę."""
    def run(ip, end, fn, args):
        web_ip.set(ip)
        web_end.set(end)
        web_cancelled.set(cancelled)
        return [] if web_stopped() else fn(*args)

    queues = defaultdict(deque)
    for i, (ip, fn, args) in enumerate(jobs):
        queues[ip].append((i, fn, args))
    ready = deque(queues)
    pending, ends, active = {}, {}, Counter()

    def expired(ip):
        if monotonic() < ends[ip]:
            return False
        queues[ip].clear()
        if not budget.expired():
            budget.skipped("Osiągnięto limit czasu testów WWW dla adresu: " + ip)
        return True

    pool = cf.ThreadPoolExecutor(max_workers=workers)
    try:
        while ready or pending:
            if cancelled() or budget.expired():
                return
            while ready and len(pending) < workers:
                if cancelled() or budget.expired():
                    return
                ip = ready.popleft()
                end = ends.setdefault(ip, min(budget.end, monotonic() + WEB_IP_SECONDS))
                if expired(ip) or not queues[ip]:
                    continue
                i, fn, args = queues[ip].popleft()
                pending[pool.submit(run, ip, end, fn, args)] = (i, ip)
                active[ip] += 1
                if active[ip] < PER_ADDRESS and queues[ip]:
                    ready.append(ip)
            if not pending:
                break
            done, _ = cf.wait(pending, timeout=.05, return_when=cf.FIRST_COMPLETED)
            for future in done:
                if cancelled():
                    return
                i, ip = pending.pop(future)
                if not expired(ip) and active[ip] == PER_ADDRESS and queues[ip]:
                    ready.append(ip)
                active[ip] -= 1
                yield i, future
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


class Deadline:
    """Jeden budżet na nagłówki, fragmenty chunked i wielowierszowe SMTP.

    Timeout gniazda odnawia się przy każdym recv. Wątek pomocniczy przerywa także
    trwający odczyt buforowany, bez względu na tempo napływania pojedynczych bajtów.
    """
    def __init__(self, timeout, cancelled):
        self.end = time.monotonic() + timeout
        self.cancelled = cancelled
        self.done = threading.Event()
        self.sock = None

    def remaining(self):
        left = self.end - time.monotonic()
        if left <= 0 or self.cancelled():
            raise TimeoutError()
        return left

    def watch(self, sock):
        self.sock = sock
        self.remaining()

    def _interrupt(self):
        try:
            while not self.done.wait(min(.05, self.remaining())):
                pass
        except TimeoutError:
            if self.sock is not None:
                try:
                    self.sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def __enter__(self):
        self.remaining()
        threading.Thread(target=self._interrupt, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.done.set()


def _open_service(request, deadline):
    """Lokalny opener zachowuje ustawienia proxy i weryfikację TLS biblioteki urllib."""
    class TimedOpen:
        def do_open(self, http_class, req, **kwargs):
            class Connection(http_class):
                def _tunnel(self):
                    deadline.watch(self.sock)
                    return super()._tunnel()

                def connect(self):
                    super().connect()
                    # Obserwacja zaczyna się przed getresponse(), obejmuje też nagłówki.
                    deadline.watch(self.sock)

            req.timeout = deadline.remaining()
            return super().do_open(Connection, req, **kwargs)

    class HTTP(TimedOpen, urllib.request.HTTPHandler):
        pass

    class HTTPS(TimedOpen, urllib.request.HTTPSHandler):
        pass

    opener = urllib.request.build_opener(HTTP, HTTPS)
    return opener.open(request, timeout=deadline.remaining())


@contextmanager
def service_response(request, timeout, cancelled, opener=None):
    """Jeden limit na odpowiedź z usługi danych, w tym przekierowania i odczyt treści."""
    with Deadline(timeout, cancelled) as deadline:
        try:
            response = (_open_service(request, deadline=deadline) if opener is None
                        else opener(request, timeout=deadline.remaining()))
            with response as stream:
                deadline.remaining()
                yield stream
                # Po shutdown() odczyt może zwrócić częściową treść lub EOF.
                deadline.remaining()
        except Exception:
            deadline.remaining()
            raise
