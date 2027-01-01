# 공개 기록 검증

공개 저장소를 내려받아 저장소 루트에서 Python 3.11 이상과 OpenSSL 3의 ts 명령을 사용한다. 계좌 정보, 비공개 엔진은 필요 없다.

```sh
python -m pip install certifi
python verify_ledger.py
```

검증기는 수익·신호 CSV의 순서와 지문, 시작 평가액, 수익과 NAV의 산술 관계, 시각 순서, 기준 자료 연결, 인증 파일의 연속성 및 서명을 검사한다. 검증 시 인증서 체인은 certifi 신뢰 저장소를 기준으로 서명 당시 시점에서 검증한다. 네트워크에서 개인 정보나 거래 내역을 요청하지 않는다.

## 무엇을 확인하는가
1. 두 CSV의 각 행에서 row_hash만 빼고 모든 값을 문자열로 유지한다. 키를 정렬하고 공백 없는 ASCII JSON으로 변환한 뒤 SHA-256을 계산한다. prev_hash는 앞 행의 지문이고 첫 행에는 0을 64번 쓴다.
2. source_row_hash는 비공개 회계 원장의 해당 행을 가리킨다. 두 원장의 사전 봉인 원문, 구성별 내역과 거래 로직을 공개하지 않는다. 지문만으로 원문의 진위나 실제 신호 사용을 검증할 수는 없다.
3. timestamp_proofs의 각 JSON은 두 체인의 끝 지문과 개수, 공개 매니페스트 지문, 직전 인증 메시지 지문을 담는다. 같은 번호의 TSR은 DigiCert 시각 인증 응답이다. 신호 번호가 최초로 포함된 인증서의 시각을 사용한다.
4. time stamp는 메시지의 존재 시각이다. GitHub 공개 시각은 해당 파일의 커밋 이력에서 확인한다. 다음 인증 메시지에는 직전 공개 버전의 커밋 및 커밋 시각을 기록한다. 실제 외부 공개 시각과 내부 프로그램 실행 시각은 다를 수 있다.
5. 원장 자체의 수치만 검증한다. 자료 공급자의 정확성, 실제 체결 및 전체 이력의 영구 보존은 보장하지 않는다. 외부 검토자는 확인한 서명과 지문 사본을 따로 보관할 수 있다.

[시각 인증 표준](https://www.rfc-editor.org/rfc/rfc3161.html) · [DigiCert 시각 인증](https://knowledge.digicert.com/general-information/rfc3161-compliant-time-stamp-authority-server) · [계산 기준](methodology.md)
