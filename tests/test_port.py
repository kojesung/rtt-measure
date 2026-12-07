"""서버 포트를 443으로 고정하지 않고 URL에서 읽는지 확인한다(sudo·네트워크 불필요).

  1) capture.py: URL에서 포트를 읽음(기본 443, :8443), http://는 거부
  2) capture.py: tcpdump 필터·--check 명령에 그 포트가 들어감
  3) analyze.py: --port로 443이 아닌 연결을 찾음, 없으면 443으로 찾다가 실패
  4) analyze.py: --window의 run-N.json에 적힌 port를 읽음, --port가 있으면 그게 우선
"""
import json, os, subprocess, sys, tempfile
D = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(D, '..', 'skills', 'rtt-measure', 'scripts')
sys.path.insert(0, D); sys.path.insert(0, SCRIPTS)
import capture
from gen import Flow, HOST

fail = 0
def check(name, ok, detail=''):
    global fail
    fail += not ok
    print(f"{'OK ' if ok else 'FAIL'} {name}: {detail}")


# 1) URL → 포트
check('https 기본 443', capture.url_port('https://example.com/') == 443)
check('URL에 적힌 포트', capture.url_port('https://example.com:8443/a') == 8443)
try:
    capture.url_port('http://example.com/')
    check('http:// 거부', False, '예외 없음')
except ValueError as e:
    check('http:// 거부', 'https://' in str(e), str(e))

# 2) tcpdump 명령
cmd = capture.tcpdump_cmd('en0', '/tmp/x.pcap', 8443)
check('필터에 그 포트', cmd[-1] == 'tcp port 8443', cmd)
check('포트를 안 주면 443', capture.tcpdump_cmd('en0', '/tmp/x.pcap')[-1] == 'tcp port 443')
with tempfile.TemporaryDirectory() as d:
    out = subprocess.run([sys.executable, os.path.join(SCRIPTS, 'capture.py'), '--check', '--iface', 'none0', '--out', d,
                          'https://example.com:8443/'], capture_output=True, text=True)
    check('--check 수동 명령에 그 포트', "'tcp port 8443'" in out.stdout, out.stdout.strip().splitlines()[-1:])

# 3), 4) analyze.py
def build(path, port):
    f = Flow(rtt=0.02, port=port)
    t = f.handshake(); f.request(t); f.burst(t + 0.02, 5)
    t2 = t + 0.03; f.request(t2); f.burst(t2 + 0.02, 40); f.burst(t2 + 0.04, 30)
    f.write(path)

def run(*args):
    out = subprocess.run([sys.executable, '-I', os.path.join(SCRIPTS, 'analyze.py'), *args], capture_output=True, text=True)
    return json.loads(out.stdout) if out.returncode == 0 else {'error': out.stderr.strip()}

with tempfile.TemporaryDirectory() as d:
    pcap = os.path.join(d, 'p.pcap'); build(pcap, 8443)
    pcap443 = os.path.join(d, 'q.pcap'); build(pcap443, 443)
    def run_json(port):
        p = os.path.join(d, f'run-{port}.json')
        meta = {'window': {'start': 0, 'end': 1e12}}
        if port:
            meta['port'] = port
        json.dump(meta, open(p, 'w'))
        return p

    r = run(pcap, '--host', HOST, '--port', '8443')
    check('--port 8443으로 찾음', 'error' not in r and len(r['stages']) == 2, r.get('error', ''))
    r = run(pcap, '--host', HOST)
    check('--port 없으면 443으로 찾다가 실패', 'error' in r and 'port=443' in r['error'], r.get('error', ''))
    r = run(pcap, '--host', HOST, '--window', run_json(8443))
    check('run-N.json의 port를 읽음', 'error' not in r, r.get('error', ''))
    r = run(pcap443, '--host', HOST, '--window', run_json(None))
    check('port 없는 예전 run-N.json은 443', 'error' not in r, r.get('error', ''))
    r = run(pcap443, '--host', HOST, '--window', run_json(8443), '--port', '443')
    check('--port가 run-N.json보다 우선', 'error' not in r, r.get('error', ''))

sys.exit(1 if fail else 0)
