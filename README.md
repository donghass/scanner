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
- **고급 탐지 기능**:
  - SQL Injection: Boolean-based, Error-based, Time-based, UNION-based 모두 지원
  - XSS: HTML 및 JSON 응답 모두 탐지, POST 요청 JSON body 지원
- **동적 분석**: JSON 응답의 동적 키 탐지, JavaScript AST 파싱을 통한 엔드포인트 발견
- **자동 세션 관리**: 로그인 엔드포인트 자동 탐지 및 세션 쿠키 관리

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

1. **엔드포인트 자동 탐지**: 
   - **HTML 파싱** (BeautifulSoup): 링크, 폼, 이미지, 스크립트 태그에서 엔드포인트 추출
   - **JavaScript AST 파싱** (esprima): JavaScript 코드에서 API 호출 패턴 추출 (`fetch`, `axios` 등)
   - **API 응답 분석**: JSON 응답 및 에러 메시지에서 파라미터 추론
   - **BFS 탐색**: 발견된 링크를 따라가며 더 많은 엔드포인트 발견

2. **파라미터 자동 탐지**:
   - URL 쿼리 파라미터 자동 추출
   - HTML 폼의 input 필드에서 파라미터 이름 추출
   - JavaScript 코드에서 파라미터 추출
   - API 응답 및 에러 메시지에서 파라미터 추론
   - 동적 테스트를 통한 파라미터 유효성 검증

3. **자동 세션 관리**:
   - 로그인 엔드포인트 자동 탐지 (`/api/auth/login`, `/login` 등)
   - 공통 자격증명으로 자동 로그인 시도
   - 세션 쿠키 자동 추출 및 관리

4. **이전 스캔 결과 재사용**: `reports/` 디렉토리의 이전 보고서에서 엔드포인트 재사용
   - 같은 호스트의 이전 스캔 결과에서 엔드포인트 추출
   - 포트 변경 시 자동으로 포트 업데이트

5. **기본 취약 엔드포인트**: 각 취약점 타입에 맞는 기본 엔드포인트 포함
   - **SQL Injection**: `/api/students/search`, `/api/schedule`, `/api/attendance`, `/api/progress` 등 (seProject 기반)
   - **XSS**: `/api/board/preview`, `/api/board`, `/api/board/create` 등

## 출력 결과

스캔 완료 후 `reports/` 디렉토리에 다음 형식의 파일들이 생성됩니다:

- `reports/sqli_report_YYYYMMDD_HHMMSS.json`: SQL Injection JSON 형식 보고서
- `reports/sqli_report_YYYYMMDD_HHMMSS.html`: SQL Injection HTML 형식 보고서
- `reports/xss_report_YYYYMMDD_HHMMSS.json`: XSS JSON 형식 보고서
- `reports/xss_report_YYYYMMDD_HHMMSS.html`: XSS HTML 형식 보고서

**파일명 형식**: `{scan_type}_report_{timestamp}.{ext}`
- `scan_type`: `sqli` 또는 `xss`
- `timestamp`: `YYYYMMDD_HHMMSS` 형식 (초 단위까지)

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
- **sqli_scanner.py**: SQL Injection 스캔 로직
  - Boolean-based SQL Injection 탐지 (1=1/1=2 비교, JSON 배열 길이 비교)
  - Error-based SQL Injection 탐지 (SQL 에러 메시지 분석)
  - Time-based SQL Injection 탐지 (SLEEP, WAITFOR DELAY 등)
  - UNION-based SQL Injection 탐지 (응답 길이, 반영된 숫자, JSON 배열 길이 비교)
  - 동적 JSON 키 탐지 (하드코딩 없이 JSON 구조 분석)
- **sqli_detector.py**: SQL 에러 메시지 탐지
- **sqli_payloads.py**: SQL Injection 페이로드 정의 (200개 이상)
  - Error-based, UNION-based, Time-based, Boolean-based 페이로드
  - 다양한 데이터베이스 지원 (MySQL, PostgreSQL, MSSQL, Oracle, SQLite)
- **sqli_http_client.py**: HTTP 요청 처리
- **sqli_endpoint_discovery.py**: 엔드포인트 자동 탐지
  - BeautifulSoup를 통한 HTML 파싱
  - JavaScript AST 파싱 (esprima)을 통한 API 호출 추출
  - BFS 탐색으로 깊이 있는 엔드포인트 발견
- **sqli_session_manager.py**: 세션 관리 (자동 로그인 포함)
- **scan.py**: 실행 스크립트

### xss 패키지
- **xss_scanner.py**: XSS 스캔 로직
  - Reflected XSS 탐지
  - Stored XSS 탐지
  - JSON 응답에서 XSS 탐지 (프론트엔드 innerHTML 사용 시 실행 가능)
- **xss_detector.py**: XSS 탐지
  - HTML 응답 분석 (script 태그, 이벤트 핸들러, HTML 속성)
  - JSON 응답 분석 (취약한 필드명 우선 탐지)
  - HTML 엔티티 이스케이프 확인 (False Positive 제거)
- **xss_payloads.py**: XSS 페이로드 정의
- **xss_http_client.py**: HTTP 요청 처리
  - POST 요청을 JSON body로 전송 (Flask `request.get_json()` 지원)
- **xss_endpoint_discovery.py**: 엔드포인트 자동 탐지
  - BeautifulSoup를 통한 HTML 파싱
  - JavaScript AST 파싱을 통한 API 호출 추출
- **xss_session_manager.py**: 세션 관리 (자동 로그인 포함)
- **scan.py**: 실행 스크립트

### report 패키지
- **json_reporter.py**: JSON 형식 보고서 생성
- **html_reporter.py**: HTML 형식 보고서 생성
- **templates/report_template.html**: HTML 보고서 템플릿

## 탐지 기능 상세

### SQL Injection 탐지

1. **Boolean-based SQL Injection**
   - `1=1`과 `1=2` 응답 비교
   - JSON 배열 길이 동적 비교 (하드코딩된 키 없음)
   - 응답 길이 차이 분석

2. **Error-based SQL Injection**
   - SQL 에러 메시지 패턴 탐지
   - 다양한 데이터베이스 에러 메시지 지원

3. **Time-based SQL Injection**
   - `SLEEP(5)`, `WAITFOR DELAY`, `pg_sleep()` 등 시간 지연 탐지
   - 응답 시간 비교 (정상 응답 시간 + 3초 이상 지연)

4. **UNION-based SQL Injection**
   - 응답 길이 변화 감지
   - UNION SELECT 숫자 반영 확인
   - JSON 배열 길이 동적 비교
   - 키워드 빈도 증가 확인

### XSS 탐지

1. **HTML 응답 분석**
   - `<script>` 태그 내부 페이로드 탐지
   - 이벤트 핸들러 (`onerror`, `onclick` 등) 탐지
   - HTML 속성 내 페이로드 탐지
   - HTML 엔티티 이스케이프 확인 (False Positive 제거)

2. **JSON 응답 분석**
   - JSON 구조 재귀적 탐색
   - 취약한 필드명 우선 탐지 (`content`, `preview`, `title` 등)
   - 이스케이프 여부 확인
   - 프론트엔드에서 `dangerouslySetInnerHTML` 사용 시 실행 가능 여부 판단

3. **POST 요청 지원**
   - JSON body로 페이로드 전송
   - Flask `request.get_json()` 호환

## 주의사항

- `--url` 옵션은 **필수**입니다. 없으면 오류가 발생합니다.
- 세션 쿠키가 필요한 경우:
  - `--session` 옵션으로 수동 지정
  - 또는 자동 로그인 기능 사용 (기본 자격증명: `ehdgk/ehdgk`)
  - 또는 기본 세션 쿠키 자동 사용
- `--endpoints`와 `--params`를 지정하지 않으면 자동으로 엔드포인트를 탐지합니다.
- 보고서는 `reports/` 디렉토리에 생성되며, 파일명에 스캔 타입과 타임스탬프가 포함됩니다.
- `--full` 옵션을 사용하면 더 많은 페이로드를 테스트하지만 시간이 더 걸립니다.
