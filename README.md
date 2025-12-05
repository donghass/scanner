# Web Vulnerability Scanner

웹 애플리케이션 취약점 스캐너 프로젝트 - 완전 분리된 패키지 구조

## 프로젝트 구조

```
scanner/
├── sqli/                    # SQL Injection 전용 패키지 (완전 독립)
│   ├── __init__.py
│   ├── sqli_scanner.py      # SQL Injection 스캐너
│   ├── sqli_detector.py     # SQL Injection 탐지기
│   ├── sqli_payloads.py     # SQL Injection 페이로드
│   ├── sqli_http_client.py  # HTTP 클라이언트
│   ├── sqli_endpoint_discovery.py  # 엔드포인트 탐지
│   ├── sqli_session_manager.py     # 세션 관리
│   └── scan.py              # 실행 스크립트
│
├── xss/                     # XSS 전용 패키지 (완전 독립)
│   ├── __init__.py
│   ├── xss_scanner.py       # XSS 스캐너
│   ├── xss_detector.py      # XSS 탐지기
│   ├── xss_payloads.py      # XSS 페이로드
│   ├── xss_http_client.py   # HTTP 클라이언트
│   ├── xss_endpoint_discovery.py  # 엔드포인트 탐지
│   ├── xss_session_manager.py     # 세션 관리
│   └── scan.py             # 실행 스크립트
│
└── report/                  # 공통 보고서 생성
    ├── __init__.py
    ├── json_reporter.py
    ├── html_reporter.py
    └── templates/
        └── report_template.html
```

## 특징

- **완전 분리**: sqli와 xss 패키지는 서로 독립적으로 작동 (공통 코드 없음)
- **자동화**: 엔드포인트 자동 탐지 및 이전 스캔 결과 재사용
- **독립 실행**: 각 패키지를 별도로 실행 가능
- **타겟 URL 지정**: `--url` 옵션으로 원하는 타겟 지정 가능
- **유연한 옵션**: 수동 엔드포인트 지정 또는 자동 탐지 선택 가능

## 사용 방법

### SQL Injection 스캔

```bash
# 기본 사용 (자동 엔드포인트 탐지 및 이전 결과 재사용)
python sqli/scan.py --url http://192.168.100.85:8080

# 특정 엔드포인트만 스캔
python sqli/scan.py --url http://192.168.100.85:8080 --endpoints /api/students/search --params q

# 여러 엔드포인트 스캔
python sqli/scan.py --url http://192.168.100.85:8080 --endpoints /api/students/search /api/products --params q id

# 전체 페이로드 모드 (더 많은 페이로드 테스트)
python sqli/scan.py --url http://192.168.100.85:8080 --full

# 세션 없이 실행
python sqli/scan.py --url http://192.168.100.85:8080 --no-session

# 최대 엔드포인트 수 제한
python sqli/scan.py --url http://192.168.100.85:8080 --max-endpoints 10
```

### XSS 스캔

```bash
# 기본 사용 (자동 엔드포인트 탐지 및 이전 결과 재사용)
python xss/scan.py --url http://192.168.100.85:8080

# 특정 엔드포인트만 스캔
python xss/scan.py --url http://192.168.100.85:8080 --endpoints /api/board/preview --params content

# 여러 엔드포인트 스캔
python xss/scan.py --url http://192.168.100.85:8080 --endpoints /api/board/preview /api/board/create --params content title

# 전체 페이로드 모드
python xss/scan.py --url http://192.168.100.85:8080 --full

# 세션 없이 실행
python xss/scan.py --url http://192.168.100.85:8080 --no-session

# 최대 엔드포인트 수 제한
python xss/scan.py --url http://192.168.100.85:8080 --max-endpoints 10
```

## 주요 옵션

### 공통 옵션 (sqli/scan.py, xss/scan.py)

| 옵션 | 설명 | 필수 여부 |
|------|------|----------|
| `--url` | 타겟 URL (예: http://localhost:8080) | **필수** |
| `--endpoints` | 수동으로 지정할 엔드포인트 경로 (여러 개 가능) | 선택 |
| `--params` | 수동으로 지정할 파라미터 이름 (여러 개 가능, 쉼표로 구분) | 선택 |
| `--session` | 세션 쿠키 값 | 선택 |
| `--no-session` | 세션 쿠키 사용 안 함 | 선택 |
| `--quick` | 빠른 모드 (기본값: True, 핵심 페이로드만) | 선택 |
| `--full` | 전체 페이로드 모드 (모든 페이로드 테스트) | 선택 |
| `--max-endpoints` | 최대 엔드포인트 수 (기본값: 20) | 선택 |

**참고**: `--endpoints`와 `--params`를 지정하지 않으면 자동으로 엔드포인트를 탐지합니다.

## 자동화 기능

1. **엔드포인트 자동 탐지**: HTML 파싱을 통한 엔드포인트 자동 발견
   - 링크(`<a>` 태그)에서 엔드포인트 추출
   - 폼(`<form>` 태그)에서 엔드포인트 및 파라미터 추출
   - GET 파라미터 자동 감지

2. **이전 스캔 결과 재사용**: `reports/report.json`에서 이전에 발견된 엔드포인트 재사용
   - 같은 호스트의 이전 스캔 결과에서 엔드포인트 추출
   - 포트 변경 시 자동으로 포트 업데이트

3. **기본 취약 엔드포인트**: 각 취약점 타입에 맞는 기본 엔드포인트 포함
   - SQL Injection: `/api/students/search`, `/api/products`, `/search` 등
   - XSS: `/api/board/preview`, `/api/board/create` 등

## 출력 결과

스캔 완료 후 `reports/` 디렉토리에 다음 파일들이 생성됩니다:

- `reports/report.json`: JSON 형식 보고서 (모든 취약점 정보)
- `reports/report.html`: HTML 형식 보고서 (브라우저에서 확인 가능)

**참고**: 기존 보고서는 덮어씌워집니다.

## 요구사항

```bash
pip install -r requirements.txt
```

## 실행 예시

### SQL Injection 스캔 예시

```bash
# 기본 실행 (자동 엔드포인트 탐지)
python sqli/scan.py --url http://localhost:8080

# 특정 엔드포인트만 테스트
python sqli/scan.py --url http://localhost:8080 --endpoints /api/students/search --params q

# 전체 페이로드로 상세 스캔
python sqli/scan.py --url http://localhost:8080 --full
```

### XSS 스캔 예시

```bash
# 기본 실행 (자동 엔드포인트 탐지)
python xss/scan.py --url http://localhost:8080

# POST 엔드포인트 테스트
python xss/scan.py --url http://localhost:8080 --endpoints /api/board/preview --params content

# 전체 페이로드로 상세 스캔
python xss/scan.py --url http://localhost:8080 --full
```

## 프로젝트 구조 상세

### sqli 패키지
- **sqli_scanner.py**: SQL Injection 스캔 로직 (Boolean-based, Error-based)
- **sqli_detector.py**: SQL 에러 메시지 탐지
- **sqli_payloads.py**: SQL Injection 페이로드 정의
- **sqli_http_client.py**: HTTP 요청 처리
- **sqli_endpoint_discovery.py**: 엔드포인트 자동 탐지
- **sqli_session_manager.py**: 세션 관리
- **scan.py**: 실행 스크립트

### xss 패키지
- **xss_scanner.py**: XSS 스캔 로직 (Reflected, Stored, DOM-based)
- **xss_detector.py**: XSS 탐지 (HTML, JSON 응답 구분)
- **xss_payloads.py**: XSS 페이로드 정의
- **xss_http_client.py**: HTTP 요청 처리
- **xss_endpoint_discovery.py**: 엔드포인트 자동 탐지
- **xss_session_manager.py**: 세션 관리
- **scan.py**: 실행 스크립트

### report 패키지
- **json_reporter.py**: JSON 형식 보고서 생성
- **html_reporter.py**: HTML 형식 보고서 생성
- **templates/report_template.html**: HTML 보고서 템플릿

## 주의사항

- `--url` 옵션은 **필수**입니다. 없으면 오류가 발생합니다.
- 세션 쿠키가 필요한 경우 `--session` 옵션을 사용하거나 기본 세션 쿠키가 자동으로 사용됩니다.
- `--endpoints`와 `--params`를 지정하지 않으면 자동으로 엔드포인트를 탐지합니다.
- 보고서는 `reports/` 디렉토리에 생성되며, 기존 보고서는 덮어씌워집니다.
