# sqli/sqli_scanner.py

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqli.sqli_http_client import HTTPClient
from sqli.sqli_detector import SQLiDetector
from sqli.sqli_payloads import SQLiPayloads
import time
import json


class SQLiScanner:
    """
    SQL Injection 전용 스캐너
    - SQL Injection 취약점만 탐지
    - Boolean-based, Error-based, Time-based, UNION-based 탐지 지원
    - 독립적으로 실행 가능
    """

    def __init__(self, session_manager=None, quick_mode=True):
        self.http_client = HTTPClient(session_manager=session_manager)
        self.sqli_detector = SQLiDetector()
        self.quick_mode = quick_mode
        self.vulnerabilities = []
        self.vulnerable_params = set()

    def scan_endpoint(self, url, params, method="GET"):
        """특정 엔드포인트 SQL Injection 스캔"""
        print(f"\n[SQLi SCAN] Endpoint → {url} ({method})")
        print(f"[INFO] Parameters: {params}")

        sqli_payloads_obj = SQLiPayloads()
        sqli_payloads = sqli_payloads_obj.get_all()[:10] if self.quick_mode else sqli_payloads_obj.get_all()
        boolean_pairs = sqli_payloads_obj.get_boolean_pairs()

        for param in params:
            if (url, param) in self.vulnerable_params:
                print(f"[SKIP] {param} - 이미 취약점 발견됨")
                continue
            
            # Boolean-based SQL Injection 테스트 (우선)
            for payload_true, payload_false in boolean_pairs:
                normal_response = self.http_client.get_with_payload(url, param, "")
                true_response = self.http_client.get_with_payload(url, param, payload_true)
                false_response = self.http_client.get_with_payload(url, param, payload_false)
                
                if normal_response and true_response and false_response:
                    normal_body = normal_response.get("body", "")
                    true_body = true_response.get("body", "")
                    false_body = false_response.get("body", "")
                    
                    normal_len = len(normal_body)
                    true_len = len(true_body)
                    false_len = len(false_body)
                    
                    try:
                        normal_data = json.loads(normal_body) if normal_body else {}
                        true_data = json.loads(true_body) if true_body else {}
                        false_data = json.loads(false_body) if false_body else {}
                        
                        # 다양한 JSON 구조 지원 (students, data, results 등)
                        normal_count = 0
                        true_count = 0
                        false_count = 0
                        
                        # 더 많은 JSON 키워드 추가
                        json_keys = [
                            'students', 'student', 'data', 'results', 'items', 'users', 'products',
                            'list', 'array', 'records', 'rows', 'entries', 'content', 'response',
                            'result', 'output', 'collection', 'dataset', 'entities', 'objects',
                            'members', 'accounts', 'customers', 'orders', 'posts', 'articles',
                            'comments', 'messages', 'notifications', 'files', 'documents',
                            'categories', 'tags', 'schedules', 'events', 'tasks', 'projects'
                        ]
                        
                        for key in json_keys:
                            if isinstance(normal_data.get(key), list):
                                normal_count = len(normal_data.get(key))
                            if isinstance(true_data.get(key), list):
                                true_count = len(true_data.get(key))
                            if isinstance(false_data.get(key), list):
                                false_count = len(false_data.get(key))
                        
                        is_vulnerable = False
                        causes = []
                        
                        if true_count > normal_count and true_count > false_count:
                            is_vulnerable = True
                            causes.append(f"Boolean-based SQL Injection: 1=1에서 {true_count}개 결과, 정상에서 {normal_count}개 결과")
                        elif true_len > normal_len * 1.5:
                            is_vulnerable = True
                            causes.append(f"응답 길이 차이: 1=1={true_len} bytes, 정상={normal_len} bytes")
                        elif true_body != false_body and true_len != false_len:
                            is_vulnerable = True
                            causes.append(f"1=1과 1=2의 응답이 다름 (길이: {true_len} vs {false_len})")
                        
                        if is_vulnerable:
                            causes.append("조건부 SQL 쿼리 조작 가능")
                            vuln = {
                                "type": "SQL Injection",
                                "endpoint": url,
                                "param": param,
                                "payload": f"{payload_true} / {payload_false}",
                                "severity": "CRITICAL",
                                "causes": causes,
                                "response_context": f"True: {true_count}개/{true_len} bytes, Normal: {normal_count}개/{normal_len} bytes, False: {false_count}개/{false_len} bytes"
                            }
                            self.vulnerabilities.append(vuln)
                            self.vulnerable_params.add((url, param))
                            print(f"[!] SQLi 취약점 발견 (Boolean-based): {param} = {payload_true}")
                            print(f"    결과 수: True={true_count}, Normal={normal_count}, False={false_count}")
                            break
                    except (json.JSONDecodeError, AttributeError, KeyError):
                        # JSON이 아닌 경우 - 길이로만 판단
                        if true_len != false_len and true_len > normal_len * 1.2:
                            causes = [
                                f"Boolean-based SQL Injection 탐지됨 (응답 길이 차이)",
                                f"1=1 응답: {true_len} bytes, 정상: {normal_len} bytes, 1=2: {false_len} bytes",
                                "조건부 SQL 쿼리 조작 가능"
                            ]
                            vuln = {
                                "type": "SQL Injection",
                                "endpoint": url,
                                "param": param,
                                "payload": f"{payload_true} / {payload_false}",
                                "severity": "CRITICAL",
                                "causes": causes,
                                "response_context": f"True: {true_len} bytes, Normal: {normal_len} bytes, False: {false_len} bytes"
                            }
                            self.vulnerabilities.append(vuln)
                            self.vulnerable_params.add((url, param))
                            print(f"[!] SQLi 취약점 발견 (Boolean-based): {param} = {payload_true}")
                            print(f"    응답 길이 차이: {true_len} vs {normal_len} vs {false_len} bytes")
                            break
            
            # Error-based SQL Injection 테스트
            for payload in sqli_payloads:
                response = self.http_client.get_with_payload(url, param, payload)

                if response and response.get("body"):
                    result = self.sqli_detector.detect_error_based(payload, response["body"], url)
                    if result:
                        causes = ["SQL 에러 메시지 노출"]
                        vuln = {
                            "type": "SQL Injection",
                            "endpoint": url,
                            "param": param,
                            "payload": payload,
                            "severity": "CRITICAL",
                            "causes": causes,
                            "response_context": response["body"][:200]
                        }
                        self.vulnerabilities.append(vuln)
                        self.vulnerable_params.add((url, param))
                        print(f"[!] SQLi 취약점 발견 (Error-based): {param} = {payload[:30]}...")
                        break
            
            # Time-based SQL Injection 테스트
            if (url, param) not in self.vulnerable_params:
                time_payloads = sqli_payloads_obj.time_based
                # 정상 응답 시간 측정 (베이스라인)
                normal_response = self.http_client.get_with_payload(url, param, "")
                normal_time = normal_response.get("time", 0) if normal_response else 0
                
                # Time-based 테스트를 위해 timeout 임시 증가
                original_timeout = self.http_client.timeout
                self.http_client.timeout = 10  # SLEEP(5)를 위해 10초로 증가
                
                try:
                    for time_payload in time_payloads:
                        start_time = time.time()
                        time_response = self.http_client.get_with_payload(url, param, time_payload)
                        elapsed_time = time.time() - start_time
                        
                        if time_response:
                            # 정상 응답 시간보다 3초 이상 지연되면 Time-based SQL Injection으로 판단
                            # (네트워크 지연 고려)
                            threshold = max(3.0, normal_time + 3.0)
                            if elapsed_time >= threshold:
                                result = self.sqli_detector.detect_time_based(
                                    start_time, time.time(), threshold, time_payload, url
                                )
                                if result:
                                    causes = [f"Time-based SQL Injection: {elapsed_time:.2f}초 지연 발생 (정상: {normal_time:.2f}초)"]
                                    vuln = {
                                        "type": "SQL Injection",
                                        "endpoint": url,
                                        "param": param,
                                        "payload": time_payload,
                                        "severity": "CRITICAL",
                                        "causes": causes,
                                        "response_context": f"응답 시간: {elapsed_time:.2f}초 (정상: {normal_time:.2f}초)"
                                    }
                                    self.vulnerabilities.append(vuln)
                                    self.vulnerable_params.add((url, param))
                                    print(f"[!] SQLi 취약점 발견 (Time-based): {param} = {time_payload[:30]}...")
                                    print(f"    응답 지연: {elapsed_time:.2f}초 (정상: {normal_time:.2f}초)")
                                    break
                finally:
                    # timeout 원래대로 복구
                    self.http_client.timeout = original_timeout
            
            # UNION-based SQL Injection 테스트
            if (url, param) not in self.vulnerable_params:
                union_payloads = sqli_payloads_obj.union_based
                normal_response = self.http_client.get_with_payload(url, param, "")
                
                for union_payload in union_payloads:
                    union_response = self.http_client.get_with_payload(url, param, union_payload)
                    
                    if normal_response and union_response:
                        normal_body = normal_response.get("body", "")
                        union_body = union_response.get("body", "")
                        
                        normal_len = len(normal_body)
                        union_len = len(union_body)
                        
                        is_union_vulnerable = False
                        causes = []
                        
                        # 1. 응답 길이 비교 (UNION으로 추가 데이터 반환)
                        if union_len > normal_len * 1.3:  # 30% 이상 증가
                            is_union_vulnerable = True
                            causes.append(f"UNION-based: 응답 길이 증가 ({normal_len} → {union_len} bytes)")
                        
                        # 2. UNION SELECT의 숫자들이 응답에 나타나는지 확인
                        union_numbers = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '13', '14']
                        found_numbers = []
                        for num in union_numbers:
                            # 숫자가 응답에 있고, 정상 응답에는 없거나 더 적게 나타남
                            normal_count = normal_body.count(num)
                            union_count = union_body.count(num)
                            if union_count > normal_count + 2:  # 2개 이상 더 많이 나타남
                                found_numbers.append(num)
                        
                        if found_numbers:
                            is_union_vulnerable = True
                            causes.append(f"UNION SELECT 숫자 반영: {', '.join(found_numbers[:5])}")
                        
                        # 3. JSON 응답에서 데이터 개수 증가 확인 (동적 키 탐지)
                        try:
                            normal_data = json.loads(normal_body) if normal_body else {}
                            union_data = json.loads(union_body) if union_body else {}
                            
                            # JSON이 배열인 경우 직접 확인
                            if isinstance(normal_data, list) and isinstance(union_data, list):
                                if len(union_data) > len(normal_data):
                                    is_union_vulnerable = True
                                    causes.append(f"UNION으로 인한 배열 길이 증가 ({len(normal_data)} → {len(union_data)})")
                            elif isinstance(normal_data, dict) and isinstance(union_data, dict):
                                # 모든 키를 동적으로 확인
                                for key in union_data.keys():
                                    if isinstance(union_data.get(key), list):
                                        normal_list = normal_data.get(key, [])
                                        union_list = union_data.get(key, [])
                                        if isinstance(normal_list, list) and len(union_list) > len(normal_list):
                                            is_union_vulnerable = True
                                            causes.append(f"UNION으로 인한 '{key}' 배열 길이 증가 ({len(normal_list)} → {len(union_list)})")
                                            break
                        except (json.JSONDecodeError, AttributeError, KeyError):
                            pass
                        
                        # 4. 응답 내용이 크게 다름 (HTML 구조 변경 등)
                        if union_body != normal_body:
                            if not is_union_vulnerable:
                                # 응답에 특정 패턴이 있는지 확인 (더 많은 키워드)
                                union_keywords = [
                                    'union', 'select', 'null', 'student', 'students', 'name', 'id',
                                    'username', 'password', 'email', 'user', 'admin', 'account',
                                    'data', 'result', 'results', 'item', 'items', 'list', 'array',
                                    'record', 'records', 'row', 'rows', 'entry', 'entries',
                                    'content', 'response', 'output', 'collection', 'dataset'
                                ]
                                if any(keyword in union_body.lower() for keyword in union_keywords):
                                    is_union_vulnerable = True
                                    causes.append("UNION 쿼리로 인한 응답 내용 변경")
                                
                                # 키워드 빈도 비교 (더 많은 키워드)
                                keywords = [
                                    'student', 'students', 'name', 'id', 'username', 'password',
                                    'email', 'user', 'admin', 'account', 'data', 'result', 'results',
                                    'item', 'items', 'list', 'array', 'record', 'records', 'row',
                                    'rows', 'entry', 'entries', 'content', 'response', 'output',
                                    'collection', 'dataset', 'entity', 'entities', 'object', 'objects'
                                ]
                                for keyword in keywords:
                                    normal_count = normal_body.lower().count(keyword)
                                    union_count = union_body.lower().count(keyword)
                                    if union_count > normal_count:
                                        is_union_vulnerable = True
                                        causes.append(f"'{keyword}' 키워드 빈도 증가 ({normal_count} → {union_count})")
                                        break
                        
                        if is_union_vulnerable:
                            causes.append("UNION SELECT 쿼리 조작 가능")
                            vuln = {
                                "type": "SQL Injection",
                                "endpoint": url,
                                "param": param,
                                "payload": union_payload,
                                "severity": "CRITICAL",
                                "causes": causes,
                                "response_context": f"Normal: {normal_len} bytes, UNION: {union_len} bytes"
                            }
                            self.vulnerabilities.append(vuln)
                            self.vulnerable_params.add((url, param))
                            print(f"[!] SQLi 취약점 발견 (UNION-based): {param} = {union_payload[:30]}...")
                            if found_numbers:
                                print(f"    발견된 숫자: {', '.join(found_numbers[:5])}")
                            break

    def scan(self, endpoints):
        """엔드포인트 리스트 SQL Injection 스캔"""
        start_time = time.time()

        print("=" * 60)
        print("SQL Injection 스캔 시작")
        if self.quick_mode:
            print("[INFO] 빠른 모드 활성화 - 핵심 페이로드만 테스트")
        print("=" * 60)

        for ep in endpoints:
            url = ep["url"]
            params = ep["params"]
            method = ep.get("method", "GET")
            self.scan_endpoint(url, params, method)

        elapsed = time.time() - start_time
        print(f"\n{'='*60}")
        print(f"SQL Injection 스캔 완료 (소요 시간: {elapsed:.2f}초)")
        print(f"[INFO] 총 {len(self.vulnerabilities)}개의 SQL Injection 취약점 발견")
        print("=" * 60)
        
        return self.vulnerabilities

