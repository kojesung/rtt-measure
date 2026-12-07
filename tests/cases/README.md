# 합성 캡처 케이스

실측에서 오판이 나왔던 패턴을 합성 pcap으로 재현해, analyze.py가 그 패턴을 계속 맞게 판정하는지 확인합니다. 케이스 하나가 폴더 하나입니다.

```
cases/<케이스>/
  case.py     build(path)로 합성 pcap을 만들고, EXPECTED에 기대값을 적는다
  README.md   재현하는 실측 상황, 합성 캡처 내용, 기대값의 근거, 실패하면 의심할 곳
```

## 실행
```bash
python tests/run_cases.py                     # 전체
python tests/run_cases.py --only early-flush  # 하나만
python tests/run_cases.py --keep /tmp/cases   # 만든 pcap을 남겨 Wireshark로 보기
```
`EXPECTED`에 `loss`가 없으면 손실 흔적이 하나도 없어야 통과합니다. 손실 없는 케이스에서 손실을 잘못 잡지 않는지도 함께 확인하는 셈입니다. 단계별 `rounds`를 빼면 그 단계의 라운드는 검사하지 않습니다. `EXPECTED`에 `port`가 있으면 analyze.py에 `--port`로 넘깁니다.

기대값과 다르면 `FAIL`과 다른 항목을 출력하고 종료 코드 1로 끝납니다. 라운드 수는 정확히 맞아야 하고, 라운드 크기는 ±3세그먼트, 대기 시간은 ±5ms, RTT는 ±0.5ms까지 허용합니다(라운드 경계 세그먼트가 TCP timestamp 해상도 1ms 때문에 이웃 라운드로 넘어갈 수 있어서).

## 케이스 목록
| 폴더 | 재현하는 상황 | 핵심 기대값 |
| --- | --- | --- |
| [ssr-server-wait](ssr-server-wait/README.md) | SSR이 HTML 앞부분을 보낸 뒤 렌더하느라 멈춤 | 서버 대기 60ms, 대역폭 제한 아님 |
| [paced-slow-start](paced-slow-start/README.md) | 서버가 라운드를 고르게 나눠 보내 공백이 없음 | 4라운드, 대역폭 제한 아님 |
| [bandwidth-limited](bandwidth-limited/README.md) | 측정자 링크가 좁아 전송률이 평평함 | 대역폭 제한 |
| [early-flush](early-flush/README.md) | HTML 앞부분을 받자마자 하위 리소스 요청 | 1단계 / 2단계로 분리 |
| [inflated-handshake-rtt](inflated-handshake-rtt/README.md) | 와이파이에서 handshake RTT만 부풂 | 전송 중 RTT 20ms, 4라운드 |
| [round-phase-shift](round-phase-shift/README.md) | 큐로 라운드 간격이 최소 RTT보다 길어짐 | 4라운드 (조각 라운드 없음) |
| [network-loss](network-loss/README.md) | 세그먼트가 네트워크에서 사라져 재전송본만 보임 | 늦게 채워진 구간 1 (2단계) |
| [spurious-retransmission](spurious-retransmission/README.md) | 원본이 도착했는데 서버가 또 보냄 | 같은 구간 재수신 1 (2단계) |
| [capture-miss](capture-miss/README.md) | 클라이언트는 받았는데 tcpdump가 놓침 | 캡처 누락 1 (2단계) |
| [non-default-port](non-default-port/README.md) | 443이 아닌 포트(`:8443`)로 서비스 | `--port 8443`으로 연결을 찾고 정상 판정 |

## 케이스 추가하기
1. `cases/<새-케이스>/case.py`에 `build(path)`와 `EXPECTED`를 만든다. 합성 패킷은 `tests/gen.py`의 `Flow`로 만든다.
2. 같은 폴더에 `README.md`를 쓴다: 어떤 실측 상황인지, 기대값의 근거, 실패하면 의심할 곳.
3. 위 목록 표에 한 줄 추가한다.
