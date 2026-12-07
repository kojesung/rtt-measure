"""대역폭 제한: RTT 창마다 36세그먼트로 평평하다(2.4GHz 와이파이 69Mbps 같은 경우)."""
from gen import Flow


def build(path):
    f = Flow(rtt=0.006)
    t = f.handshake()
    f.request(t)
    f.burst(t + 0.006, 5)
    t2 = t + 0.02
    f.request(t2)
    s = t2 + 0.006
    for k, n in enumerate([30, 36, 36, 36, 36, 36, 20]):
        f.burst(s + k * 0.006, n, spread=0.00599)   # RTT 창을 꽉 채워 보냄
    f.write(path)


EXPECTED = {
    'rtt_ms': 6.0,
    'stages': [
        {'rounds': [5], 'bandwidth_limited': False},
        # 첫 라운드 30 뒤로는 전송률이 평평해져 대역폭 제한 구간 하나(36×5 + 20 = 200)로 묶인다
        {'rounds': [30, 200], 'bandwidth_limited': True},
    ],
}
