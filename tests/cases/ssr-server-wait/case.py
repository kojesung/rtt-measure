"""SSR 서버 렌더 대기: HTML 앞부분 3세그먼트 → 서버가 렌더하느라 80ms 멈춤 → 나머지 22세그먼트."""
from gen import Flow


def build(path):
    f = Flow(rtt=0.02)
    t = f.handshake()
    # 1단계: HTML. 3세그먼트를 보낸 뒤 80ms 동안 보낼 데이터가 없다가 나머지 22세그먼트
    f.request(t)
    f.burst(t + 0.02, 3)
    f.burst(t + 0.02 + 0.08, 22)
    # 2단계: 하위 리소스. 정상 슬로 스타트 40 → 80 → 30
    t2 = t + 0.02 + 0.08 + 0.03
    f.request(t2)
    f.burst(t2 + 0.02, 40)
    f.burst(t2 + 0.04, 80)
    f.burst(t2 + 0.06, 30)
    f.write(path)


EXPECTED = {
    'rtt_ms': 20.0,
    'stages': [
        # 80ms 공백 − 최소 RTT 20ms = 서버 대기 60ms. 대역폭 제한이 아니다.
        # 2라운드인 이유는 README 참고: 이 합성에서는 관측으로 올릴 수 있는 초기 cwnd 하한이 작다.
        {'rounds': [3, 22], 'bandwidth_limited': False, 'server_waits_ms': [60.0], 'stalls_ms': []},
        {'rounds': [40, 80, 30], 'bandwidth_limited': False},
    ],
}
