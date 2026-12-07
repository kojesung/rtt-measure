#!/usr/bin/env python3
"""배포된 페이지를 새 브라우저(캐시 없음, 새 연결, HTTP/2)로 여러 번 열면서 측정한다.

캡처 방식은 두 가지다.
  자동 캡처: sudo 없이 tcpdump를 쓸 수 있으면 회차마다 run-N.pcap을 직접 남긴다.
  수동 캡처(--no-capture): 사용자가 본인 터미널에서 sudo tcpdump를 켜 둔 상태에서 브라우저만 돌리고,
                          회차별 시작·끝 시각을 run-N.json에 남긴다. analyze.py가 이 시각으로 파일을 나눈다.

회차마다 run-N.json에는 HTML에 명시된 리소스 목록과 브라우저가 실제로 보낸 요청 묶음이 남는다.

사용:
  capture.py --check                                   # sudo 없이 캡처 가능한지 확인 (종료 코드 0이면 가능)
  capture.py https://example.com/ --runs 5 --warmup --out rtt-runs
  capture.py https://example.com/ --runs 5 --warmup --out rtt-runs --no-capture
"""
import argparse, json, os, platform, re, shlex, shutil, signal, subprocess, sys, threading, time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

RESOURCES_SCRIPT = """() => performance.getEntriesByType('resource').map((r) => ({
  name: r.name, initiator: r.initiatorType, protocol: r.nextHopProtocol,
  requestStart: r.requestStart, encodedBodySize: r.encodedBodySize,
}))"""
NAV_SCRIPT = """() => { const n = performance.getEntriesByType('navigation')[0];
  return n && { protocol: n.nextHopProtocol, encodedBodySize: n.encodedBodySize }; }"""
LCP_URL_SCRIPT = """() => new Promise((resolve) => {
  let last = null;
  new PerformanceObserver((l) => { const e = l.getEntries(); last = e[e.length - 1]; })
    .observe({ type: 'largest-contentful-paint', buffered: true });
  setTimeout(() => resolve(last ? (last.url || null) : null), 300);
})"""

IGNORED_REL = {'prefetch', 'icon', 'shortcut', 'apple-touch-icon', 'manifest', 'preconnect', 'dns-prefetch', 'alternate', 'canonical', 'mask-icon'}


class DeclaredResources(HTMLParser):
    """서버가 보낸 HTML 원문에 명시된 하위 리소스 (JS가 나중에 넣는 것은 포함하지 않는다)"""
    def __init__(self, base):
        super().__init__(); self.base = base; self.urls = {}

    def add(self, url, kind):
        if url and not url.startswith('data:'):
            self.urls.setdefault(urljoin(self.base, url), kind)

    def handle_starttag(self, tag, attrs):
        a = {k: (v or '') for k, v in attrs}
        if tag == 'script' and a.get('src') and 'nomodule' not in a:
            self.add(a['src'], 'script')
        elif tag == 'link' and a.get('href'):
            rels = set(a.get('rel', '').lower().split())
            if rels & IGNORED_REL:
                return
            if 'stylesheet' in rels:
                self.add(a['href'], 'stylesheet')
            elif 'modulepreload' in rels:
                self.add(a['href'], 'modulepreload')
            elif 'preload' in rels:
                self.add(a['href'], f"preload({a.get('as', '')})")
        elif tag == 'img' and a.get('src') and a.get('loading', '').lower() != 'lazy':
            self.add(a['src'], 'img')


def default_iface():
    """Linux는 any로 모든 인터페이스를 잡는다. macOS tcpdump는 any를 쓸 수 없어서 기본 경로가 나가는 인터페이스를 쓴다.
    en0으로 고정하면 유선(독·USB 랜은 보통 en5 등)으로 바꿨을 때 캡처가 비어 버린다."""
    if platform.system() != 'Darwin':
        return 'any'
    try:
        out = subprocess.run(['route', '-n', 'get', 'default'], capture_output=True, text=True, timeout=3).stdout
        for line in out.splitlines():
            key, _, value = line.strip().partition(':')
            if key == 'interface' and value.strip():
                return value.strip()
    except Exception:
        pass
    return 'en0'


DEFAULT_PORT = 443


def url_port(url):
    """측정할 서버 포트. URL에 적힌 포트(https://host:8443/), 없으면 https 기본 443.
    http://는 받지 않는다: 브라우저는 HTTP/2를 TLS 위에서만 쓰고(h2c 미지원), 대상 연결은 TLS ClientHello의 SNI로 찾는다."""
    u = urlparse(url)
    if u.scheme != 'https':
        raise ValueError(f'https:// URL만 측정할 수 있습니다 ({url}). 브라우저는 HTTP/2를 TLS 위에서만 쓰고, '
                         '대상 연결을 TLS의 SNI로 찾기 때문입니다.')
    return u.port or DEFAULT_PORT


def capture_filter(port):
    # 'tcp port N': TCP만. 같은 번호의 UDP(QUIC, HTTP/3)는 브라우저에서 --disable-quic으로 끈다.
    return f'tcp port {port}'


def tcpdump_cmd(iface, path, port=DEFAULT_PORT):
    # 패킷 전체를 저장한다: SNI(ClientHello)를 읽어야 대상 연결을 찾을 수 있다.
    # --immediate-mode: 커널이 패킷을 버퍼에 모아 두지 않고 바로 넘긴다. 이게 없으면 macOS에서 패킷이 약 1초 버퍼에 머물다
    # 써지는데, 그 사이 tcpdump를 끝내면 버퍼에 남은 패킷이 파일에 안 남고 'dropped by kernel'에도 잡히지 않는다
    # (실측: 끝나고 0.5초 뒤 종료한 curl 연결 4회 중 3회가 파일에 통째로 없음. --immediate-mode로는 4회 모두 완전).
    return ['tcpdump', '--immediate-mode', '-i', iface, '-U', '-w', path, capture_filter(port)]


def can_capture(iface, port=DEFAULT_PORT):
    """sudo 없이 tcpdump를 열 수 있는지 1초 안에 확인"""
    if not shutil.which('tcpdump'):
        return False, 'tcpdump가 설치되어 있지 않습니다.'
    try:
        p = subprocess.run(['tcpdump', '-i', iface, '-c', '1', '-w', os.devnull, capture_filter(port)],
                           capture_output=True, timeout=1.5)
        if p.returncode == 0:
            return True, 'ok'
        return False, p.stderr.decode(errors='replace').strip()
    except subprocess.TimeoutExpired:
        return True, 'ok'   # 권한이 있어 패킷을 기다리는 중이었다
    except Exception as e:
        return False, str(e)


READY_TIMEOUT_S = 10.0   # tcpdump가 캡처 준비를 마칠 때까지 기다리는 최대 시간


class Capture:
    """실행 중인 tcpdump. stderr를 계속 읽어 '캡처 준비 완료'와 종료 통계를 잡는다."""
    def __init__(self, proc):
        self.proc, self.lines = proc, []
        self.ready = threading.Event()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stderr:
            self.lines.append(line.rstrip('\n'))
            # tcpdump는 캡처를 켜고(pcap_activate) 필터를 건 뒤(pcap_setfilter) -w 파일을 열고 나서 이 줄을 출력한다.
            # -w를 써도 출력된다(-r로 파일을 읽을 때만 안 나온다). 이 줄 뒤에 지나가는 패킷은 모두 기록된다.
            if 'listening on' in line:
                self.ready.set()

    def stderr(self):
        return '\n'.join(self.lines)


def start_capture(iface, path, port=DEFAULT_PORT, timeout=READY_TIMEOUT_S):
    """tcpdump를 켜고, 캡처 준비가 끝났다는 줄('listening on ...')이 나올 때까지 기다린다.
    준비 전에 브라우저를 열면 연결의 맨 앞(SYN, ClientHello)이 파일에 남지 않아 analyze.py가 연결을 찾지 못한다."""
    proc = subprocess.Popen(tcpdump_cmd(iface, path, port), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    cap = Capture(proc)
    deadline = time.time() + timeout
    while not cap.ready.wait(0.05):
        if proc.poll() is not None:
            cap.reader.join(1)
            sys.exit('tcpdump를 시작하지 못했습니다: ' + cap.stderr().strip() + '\n수동 캡처(--no-capture)로 진행하세요.')
        if time.time() > deadline:
            proc.kill()
            sys.exit(f'tcpdump가 {timeout:g}초 안에 캡처 준비를 마치지 못했습니다("listening on" 출력 없음): '
                     + cap.stderr().strip())
    return cap


def capture_stats(text):
    """tcpdump 종료 통계. 'N packets dropped by kernel'은 커널 캡처 버퍼가 넘쳐 기록하지 못한 패킷 수다."""
    def num(pattern):
        m = re.search(r'(\d+) packets? ' + pattern, text)
        return int(m.group(1)) if m else None
    return {'captured': num('captured'), 'received_by_filter': num('received by filter'),
            'dropped_by_kernel': num('dropped by kernel'), 'dropped_by_interface': num('dropped by interface')}


def stop_capture(cap):
    """tcpdump를 끝내고 종료 통계를 돌려준다(통계를 못 읽으면 값이 None)."""
    cap.proc.send_signal(signal.SIGINT)
    try:
        cap.proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        cap.proc.kill()
    cap.reader.join(2)
    return capture_stats(cap.stderr())


def group_requests(entries, declared, gap_ms):
    """requestStart가 gap_ms 이상 벌어지면 다른 묶음 → pcap의 요청 단계와 순서·개수를 맞춰 보는 용도"""
    groups = []
    for e in sorted(entries, key=lambda x: x['requestStart']):
        if groups and e['requestStart'] - groups[-1]['last'] <= gap_ms:
            groups[-1]['items'].append(e); groups[-1]['last'] = e['requestStart']
        else:
            groups.append({'first': e['requestStart'], 'last': e['requestStart'], 'items': [e]})
    return [{'request_start_ms': round(g['first'], 1),
             'encoded_bytes': sum(i['encodedBodySize'] or 0 for i in g['items']),
             'resources': [{'name': i['name'], 'encodedBodySize': i['encodedBodySize'], 'declared_in_html': i['name'] in declared}
                           for i in g['items']]} for g in groups]


def visit(url, settle_ms):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        # 매 회차 새 브라우저: 캐시·연결 재사용 없음. QUIC을 꺼서 HTTP/2(TCP)로 연결되게 한다.
        browser = p.chromium.launch(args=['--disable-quic'])
        page = browser.new_context(viewport={'width': 1440, 'height': 900}).new_page()
        resp = page.goto(url, wait_until='load', timeout=60000)
        html = resp.text() if resp else ''
        page.wait_for_timeout(settle_ms)
        data = {'html': html, 'nav': page.evaluate(NAV_SCRIPT), 'resources': page.evaluate(RESOURCES_SCRIPT),
                'lcp_url': page.evaluate(LCP_URL_SCRIPT)}
        browser.close()
    return data


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('url', nargs='?', help='https:// URL. --check와 함께 주면 그 URL의 포트로 확인')
    ap.add_argument('--check', action='store_true', help='sudo 없이 캡처 가능한지만 확인')
    ap.add_argument('--runs', type=int, default=5)
    ap.add_argument('--out', default='rtt-runs')
    ap.add_argument('--iface', default=default_iface())
    ap.add_argument('--no-capture', action='store_true', help='캡처는 사용자가 따로 켜 두고 브라우저만 돌린다')
    ap.add_argument('--settle-ms', type=int, default=1500, help='load 이후 남은 요청을 기다리는 시간')
    ap.add_argument('--warmup', action='store_true', help='CDN 캐시를 데우는 회차를 한 번 먼저 버린다')
    ap.add_argument('--group-gap-ms', type=float, default=10, help='requestStart가 이만큼 벌어지면 다른 요청 묶음')
    a = ap.parse_args()

    try:
        port = url_port(a.url) if a.url else DEFAULT_PORT
    except ValueError as e:
        ap.error(str(e))
    if a.check:
        # 수동 캡처 명령의 -w 경로가 이 폴더 안이다. 폴더가 없으면 tcpdump가 파일을 열지 못하고 바로 끝난다.
        os.makedirs(a.out, exist_ok=True)
        ok, why = can_capture(a.iface, port)
        print('자동 캡처 가능' if ok else f'자동 캡처 불가: {why}')
        print('수동 캡처 명령어(본인 터미널에서 실행): sudo ' + shlex.join(tcpdump_cmd(a.iface, os.path.abspath(os.path.join(a.out, 'capture.pcap')), port)))
        sys.exit(0 if ok else 1)
    if not a.url:
        ap.error('URL이 필요합니다')

    host = urlparse(a.url).hostname
    os.makedirs(a.out, exist_ok=True)
    if a.warmup:
        visit(a.url, 300)
    for n in range(1, a.runs + 1):
        pcap = os.path.join(a.out, f'run-{n}.pcap')
        cap = None if a.no_capture else start_capture(a.iface, pcap, port)
        started = time.time()
        stats = None
        try:
            data = visit(a.url, a.settle_ms)
        finally:
            time.sleep(0.5)
            ended = time.time()
            if cap:
                stats = stop_capture(cap)
        parser = DeclaredResources(a.url); parser.feed(data['html'])
        declared = {u: k for u, k in parser.urls.items() if urlparse(u).hostname == host}
        other_host = sorted(u for u in parser.urls if urlparse(u).hostname != host)
        same_host = [r for r in data['resources'] if urlparse(r['name']).hostname == host]
        seen = {r['name'] for r in same_host}
        protocols = sorted({r['protocol'] for r in same_host if r['protocol']} | ({data['nav']['protocol']} if data['nav'] else set()))
        meta = {
            'url': a.url, 'host': host, 'port': port, 'protocols': protocols,   # port: analyze.py --window가 읽는다
            'window': {'start': started, 'end': ended},          # 수동 캡처 파일을 회차별로 나누는 기준
            'pcap': None if a.no_capture else pcap,
            'capture_stats': stats,                               # 자동 캡처일 때 tcpdump 종료 통계(커널 드롭 수 등)
            'html_encoded_bytes': data['nav'] and data['nav']['encodedBodySize'],
            'declared': [{'url': u, 'kind': k, 'requested': u in seen} for u, k in declared.items()],
            'declared_other_host': other_host,                    # 다른 호스트라 이 측정 범위 밖
            'lcp_in_scope': data['lcp_url'] in declared if data['lcp_url'] else None,
            'request_groups': group_requests(same_host, set(declared), a.group_gap_ms),
        }
        json.dump(meta, open(os.path.join(a.out, f'run-{n}.json'), 'w'), ensure_ascii=False, indent=2)
        print(f"[{n}/{a.runs}] protocol={protocols} 명시 리소스 {len(declared)}개")
        # HTTP/3(QUIC)은 TCP가 아니고, HTTP/1.1은 브라우저가 연결을 여러 개(보통 6개) 열어 리소스를 나눠 받으므로
        # 연결 하나의 라운드로 세는 분석이 맞지 않는다(rilog.kr 실측: 고른 연결이 HTML 다음 명시되지 않은 2MB 폰트만 실음).
        if any(p != 'h2' for p in protocols):
            print('  ! HTTP/2가 아닌 프로토콜이 섞였습니다. 이 회차는 분석에서 빼세요.')
        if stats and stats['dropped_by_kernel']:
            # 드롭 수는 필터(tcp port N)를 통과한 모든 연결 기준이라 대상 연결에서 빠졌는지는 알 수 없다.
            # 대상 연결에서 빠졌으면 analyze.py가 캡처에 없는 구간을 ACK한 것으로 찾아 '캡처 누락'으로 표시하고 budget.py가 뺀다.
            print(f"  ! tcpdump가 패킷 {stats['dropped_by_kernel']}개를 기록하지 못했습니다(커널 캡처 버퍼 넘침). "
                  "analyze.py 결과의 loss.capture_missed_ranges를 확인하세요.")
        time.sleep(1.0)  # 회차 사이 간격: 수동 캡처 파일에서 회차가 겹치지 않게


if __name__ == '__main__':
    main()
