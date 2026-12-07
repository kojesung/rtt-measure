"""캡처 누락: 클라이언트는 세그먼트를 받았지만 tcpdump가 놓쳤다(커널 캡처 버퍼 넘침 등)."""
from gen import Flow


def build(path):
    f = Flow(rtt=0.02)
    t = f.handshake()
    f.request(t)
    f.burst(t + 0.02, 5)
    t2 = t + 0.04
    f.request(t2)
    f.burst(t2 + 0.02, 30)
    f.burst(t2 + 0.04, 60, uncaptured={20})   # 클라이언트는 받았지만 캡처 파일에는 없음
    f.write(path)


EXPECTED = {
    'rtt_ms': 20.0,
    'stages': [{}, {}],
    'loss': {'duplicate_segments': 0, 'late_segments': 0, 'capture_missed_ranges': 1, 'stages': [2]},
}
