"""페이싱 슬로 스타트: 서버가 라운드마다 RTT의 60% 동안 고르게 나눠 보내 라운드 사이 공백이 거의 없다."""
from gen import Flow


def build(path):
    f = Flow(rtt=0.025)
    t = f.handshake()
    f.request(t)
    f.burst(t + 0.025, 5)
    t2 = t + 0.06
    f.request(t2)
    s = t2 + 0.025
    for k, n in enumerate([47, 66, 71, 137, 52]):
        f.burst(s + k * 0.025, n, spread=0.015)   # 페이싱: RTT의 0.6 동안 고르게
    f.write(path)


EXPECTED = {
    'rtt_ms': 25.0,
    'stages': [
        {'rounds': [5], 'bandwidth_limited': False},
        # 마지막 52는 앞 라운드와 합쳐도 cwnd 하한 안이라 cwnd가 나눈 라운드가 아니다 → 137 + 52 = 189로 합쳐 4라운드
        {'rounds': [47, 66, 71, 189], 'bandwidth_limited': False},
    ],
}
