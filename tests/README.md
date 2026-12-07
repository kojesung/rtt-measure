# 테스트

| 파일 | 확인하는 것 | 입력 |
| --- | --- | --- |
| `run_cases.py` | analyze.py가 실측 오판 패턴을 맞게 판정하는지 ([케이스 목록](cases/README.md)) | `cases/*/case.py`가 만드는 합성 pcap |
| `test_real_rounds.py` | 라운드 합치기·초기 cwnd 하한·대역폭 판정 규칙 | 실측에서 뽑은 라운드 크기 |
| `test_budget.py` | budget.py의 보고 규칙 | 합성 analysis.json |
| `test_payload.py` | 세그먼트당 데이터 계산 | 합성 pcap |
| `gen.py` | (테스트 아님) 합성 pcap 생성기 | |

## 실행
dpkt가 필요합니다.
```bash
python -m venv .venv && .venv/bin/pip install dpkt
for t in run_cases.py test_real_rounds.py test_budget.py test_payload.py; do .venv/bin/python tests/$t || echo "FAIL: $t"; done
```
모든 테스트는 실패하면 종료 코드 1로 끝납니다.
