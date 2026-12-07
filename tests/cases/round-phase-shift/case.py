"""라운드 위상 어긋남: 최소 RTT는 19ms지만 전송 중 큐가 쌓여 라운드 간격이 23ms로 늘고, 공백 없이 페이싱한다."""
from gen import Flow


def build(path):
    f = Flow(rtt=0.019, handshake_rtt=0.04)
    t = f.handshake()
    f.request(t)
    f.burst(t + 0.019, 2)
    t2 = t + 0.03
    f.request(t2)
    s = t2 + 0.019
    f.rtt_from.append((s, 0.023))                 # 2단계부터 실제 왕복(큐 포함) 23ms
    for k, n in enumerate([30, 60, 120, 32]):
        f.burst(s + k * 0.023, n, spread=0.014)   # 페이싱: 라운드 간격의 0.6
    f.write(path)


EXPECTED = {
    'rtt_ms': 19.0,
    'stages': [
        {'rounds': [2], 'bandwidth_limited': False},
        {'rounds': [30, 60, 120, 32], 'bandwidth_limited': False},
    ],
}
