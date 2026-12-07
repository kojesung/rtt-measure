# 테스트

| 파일 | 확인하는 것 | 입력 |
| --- | --- | --- |
| `run_cases.py` | analyze.py가 실측 오판 패턴을 맞게 판정하는지 ([케이스 목록](cases/README.md)) | `cases/*/case.py`가 만드는 합성 pcap |
| `test_real_rounds.py` | 라운드 합치기·초기 cwnd 하한·대역폭 판정 규칙 | 실측에서 뽑은 라운드 크기 |
| `test_budget.py` | budget.py의 보고 규칙 | 합성 analysis.json |
| `test_payload.py` | 세그먼트당 데이터 계산 | 합성 pcap |
| `test_port.py` | 서버 포트를 URL·`--port`·`run-N.json`에서 읽는지 (443 고정 아님) | 합성 pcap |
| `test_capture.py` | capture.py가 tcpdump 준비를 기다리고 종료 통계를 읽는지 | 가짜 tcpdump (sudo·네트워크 불필요) |
| `test_real_captures.py` | 실측 캡처 분석·예산 결과가 기준값에서 바뀌었는지 (회귀) | 로컬 실측 캡처 (커밋하지 않음) |
| `gen.py` | (테스트 아님) 합성 pcap 생성기 | |

## 실측 캡처 회귀 테스트
캡처와 기준값에는 호스트·네트워크 정보가 들어 있어서 커밋하지 않습니다. 캡처가 있는 컴퓨터에서만 돌고, 없으면 건너뜁니다.
```bash
export RTT_CAPTURE_DIRS="local-data:../다른/rtt-runs"   # 캡처 폴더들 (기본: local-data)
python tests/test_real_captures.py --update   # 처음 한 번, 또는 의도한 변화를 확인한 뒤 기준값 저장
python tests/test_real_captures.py            # 기준값과 비교. 바뀐 항목을 CHANGED로 출력하고 종료 코드 1
```
분석 코드를 고치는 PR은 이 테스트의 CHANGED 목록이 의도한 변화뿐인지 확인하고, PR 본문에 그 목록을 적습니다.

## 실행
dpkt가 필요합니다.
```bash
python -m venv .venv && .venv/bin/pip install dpkt
for t in run_cases.py test_real_rounds.py test_budget.py test_payload.py test_capture.py test_port.py; do .venv/bin/python tests/$t || echo "FAIL: $t"; done
```
모든 테스트는 실패하면 종료 코드 1로 끝납니다.
