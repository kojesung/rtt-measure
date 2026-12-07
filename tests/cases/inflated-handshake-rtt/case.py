"""handshake RTT 부풂: SYN→SYN+ACK가 60ms(와이파이 절전 해제 등)인데 실제 전송 중 RTT는 20ms."""
from gen import Flow


def build(path):
    f = Flow(rtt=0.02, handshake_rtt=0.06)
    t = f.handshake()
    f.request(t)
    f.burst(t + 0.02, 5)
    t2 = t + 0.045
    f.request(t2)
    s = t2 + 0.02
    for k, n in enumerate([40, 80, 160, 40]):
        f.burst(s + k * 0.02, n, spread=0.012)   # 페이싱: RTT의 0.6
    f.write(path)


EXPECTED = {
    # handshake RTT(60ms)가 아니라 TCP timestamp로 잰 전송 중 RTT를 써야 한다
    'rtt_ms': 20.0,
    'stages': [
        {'rounds': [5], 'bandwidth_limited': False},
        {'rounds': [40, 80, 160, 40], 'bandwidth_limited': False},
    ],
}
