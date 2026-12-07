"""443이 아닌 포트(https://example.com:8443/)로 서비스하는 서버. 연결 모양은 정상 슬로 스타트와 같다."""
from gen import Flow

PORT = 8443


def build(path):
    f = Flow(rtt=0.02, port=PORT)
    t = f.handshake()
    f.request(t)
    f.burst(t + 0.02, 5)
    t2 = t + 0.03
    f.request(t2)
    f.burst(t2 + 0.02, 40)
    f.burst(t2 + 0.04, 80)
    f.burst(t2 + 0.06, 30)
    f.write(path)


EXPECTED = {
    'port': PORT,          # run_cases.py가 analyze.py에 --port 8443으로 넘긴다
    'rtt_ms': 20.0,
    'stages': [
        {'rounds': [5], 'bandwidth_limited': False},
        {'rounds': [40, 80, 30], 'bandwidth_limited': False},
    ],
}
